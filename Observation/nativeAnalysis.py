"""Analyze native audio indicators for one application."""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from downloadAPKS import BASE, DEFAULT_APKEEP, DEFAULT_APKEEP_INI, DEFAULT_APK_DIRECTORY, PACKAGE_NAME, acquire, configure_logging, local_artifact, read_json, write_json
from scanFunctionReferences import DEFAULT_FUNCTIONS, FunctionSpec, artifact_sha256, load_catalog, normalize_class_name


LOGGER = logging.getLogger(__name__)
DEPENDENCIES = {"libaaudio.so": "aaudio", "libOpenSLES.so": "opensl_es", "liboboe.so": "oboe"}
NEEDED = re.compile(r"\(NEEDED\).*Shared library: \[([^]]+)\]")
SYMBOL_PATTERNS = (
    ("oboe_input", re.compile(r"(?:oboe::AudioInputStream|OboeStreamEngine::openRecordingStream|OboeStreamEngine::setupRecordingStreamParameters)")),
    ("opensl_record", re.compile(r"\bSL_IID_RECORD\b")),
    ("aaudio", re.compile(r"\bAAudio(?:Stream|_createStreamBuilder)|oboe::AudioStreamAAudio")),
    ("oboe", re.compile(r"\boboe::|\bOboeStreamEngine::")),
    ("opensl_es", re.compile(r"\bslCreateEngine\b|\bSL_IID_")),
)
PRINTABLE_STRING = re.compile(rb"[\x20-\x7e]+")


def component_files(artifact: Path, temporary: Path) -> list[tuple[str, Path]]:
    if artifact.suffix.lower() == ".apk":
        return [(artifact.name, artifact)]
    if artifact.suffix.lower() != ".xapk":
        raise ValueError(f"Unsupported artifact type: {artifact.suffix}")
    components = []
    with zipfile.ZipFile(artifact) as bundle:
        for index, member in enumerate(bundle.infolist()):
            if member.is_dir() or not member.filename.lower().endswith(".apk"):
                continue
            name = PurePosixPath(member.filename)
            if name.is_absolute() or ".." in name.parts or "\\" in member.filename:
                raise ValueError(f"Unsafe APK component path: {member.filename}")
            target = temporary / f"component-{index}.apk"
            with bundle.open(member) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
            components.append((member.filename, target))
    if not components:
        raise ValueError("XAPK contains no APK components")
    return components


def extract_libraries(artifact: Path, native_dir: Path, package: str) -> list[dict]:
    """Save libraries under package/artifact hash/component/ABI/name."""
    libraries = []
    artifact_hash = artifact_sha256(artifact)
    root = native_dir / package / artifact_hash
    with tempfile.TemporaryDirectory(prefix="observation-native-components-") as temporary_name:
        for component, component_path in component_files(artifact, Path(temporary_name)):
            safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", PurePosixPath(component).name).strip(".")
            component_id = f"{safe_name}-{hashlib.sha256(component.encode()).hexdigest()[:8]}"
            with zipfile.ZipFile(component_path) as apk:
                for member in apk.infolist():
                    if member.is_dir():
                        continue
                    parts = PurePosixPath(member.filename).parts
                    if len(parts) != 3 or parts[0] != "lib" or not parts[2].endswith(".so"):
                        continue
                    abi, filename = parts[1:]
                    if abi in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+", abi) or not re.fullmatch(r"[A-Za-z0-9_+.-]+\.so", filename):
                        raise ValueError(f"Unsafe native library path: {member.filename}")
                    target = root / component_id / abi / filename
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".native-", delete=False) as output:
                        staged = Path(output.name)
                        try:
                            with apk.open(member) as source:
                                shutil.copyfileobj(source, output)
                        except Exception:
                            staged.unlink(missing_ok=True)
                            raise
                    os.replace(staged, target)
                    libraries.append({"component": component, "abi": abi, "apk_path": member.filename, "path": target})
    return libraries


def apk_version(artifact: Path) -> str | None:
    """Read the native artifact's base APK version when Androguard is available."""
    try:
        from loguru import logger as androguard_logger
        from androguard.core.apk import APK
    except ImportError:
        return None
    androguard_logger.disable("androguard")
    try:
        with tempfile.TemporaryDirectory(prefix="observation-native-version-") as temporary_name:
            components = component_files(artifact, Path(temporary_name))
            base = next((path for name, path in components if ".config." not in name and not PurePosixPath(name).name.startswith("config.")), components[0][1])
            version = APK(str(base)).get_androidversion_name()
            return str(version) if version is not None else None
    except Exception:
        # Version metadata is optional; native evidence can still be scanned.
        return None


def tool_output(command: list[str], *, input_text: str | None = None) -> str:
    try:
        completed = subprocess.run(command, input=input_text, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"Cannot run {command[0]}: {error}") from error
    if completed.returncode:
        raise RuntimeError(f"{command[0]} failed: {completed.stderr.strip() or completed.stdout.strip()}")
    return completed.stdout


def elf_matches(library: Path) -> list[dict]:
    with library.open("rb") as source:
        magic = source.read(4)
    if magic != b"\x7fELF":
        raise ValueError(f"Not an ELF library: {library}")
    matches = []
    dynamic = tool_output(["readelf", "-d", str(library)])
    needed = set(NEEDED.findall(dynamic))
    for dependency in sorted(needed):
        if dependency in DEPENDENCIES:
            matches.append({"match_type": "dependency", "indicator": DEPENDENCIES[dependency], "value": dependency})

    symbols = tool_output(["c++filt"], input_text=tool_output(["readelf", "-Ws", str(library)]))
    found = {}
    for line in symbols.splitlines():
        fields = line.split(maxsplit=7)
        if len(fields) != 8 or not fields[0].rstrip(":").isdigit():
            continue
        name = fields[7].split("@", 1)[0]
        for indicator, pattern in SYMBOL_PATTERNS:
            if indicator not in found and pattern.search(name):
                found[indicator] = name
    for indicator, name in found.items():
        matches.append({"match_type": "symbol", "indicator": indicator, "value": name})

    # Exact library names cover dlopen() references absent from DT_NEEDED.
    data = library.read_bytes()
    for name, indicator in DEPENDENCIES.items():
        if name not in needed and re.search(rb"(?<![A-Za-z0-9_.])" + re.escape(name.encode()) + rb"(?![A-Za-z0-9_.])", data):
            matches.append({"match_type": "runtime_library_name", "indicator": indicator, "value": name})
    return matches


def jni_candidates(library: Path, specs: list[FunctionSpec]) -> list[dict]:
    """Find catalog class and method strings coexisting in one ELF library.

    This is candidate evidence only: neither a JNI lookup nor an executed call is
    established by these strings.
    """
    if not specs:
        return []
    strings = {match.group().decode("ascii") for match in PRINTABLE_STRING.finditer(library.read_bytes())}
    matches = []
    for spec in specs:
        if spec.regex:
            class_pattern = re.compile(spec.patterns()["classname"])
            method_pattern = re.compile(spec.patterns()["methodname"])
            class_names = sorted(name for name in strings if class_pattern.fullmatch(normalize_class_name(name)))
            method_names = sorted(name for name in strings if method_pattern.fullmatch(name))
        else:
            descriptor = normalize_class_name(spec.class_name)
            class_names = sorted(strings.intersection((descriptor, descriptor[1:-1], descriptor[1:-1].replace("/", "."))))
            method_names = [spec.method_name] if spec.method_name in strings else []
        if class_names and method_names:
            descriptor_found = None
            if spec.descriptor:
                if spec.regex:
                    descriptor_pattern = re.compile(spec.patterns()["descriptor"])
                    descriptor_found = any(descriptor_pattern.fullmatch(name) for name in strings)
                else:
                    descriptor_found = spec.descriptor in strings
            matches.append({
                "function_id": spec.identifier,
                "class_string": class_names[0],
                "method_string": method_names[0],
                "descriptor_found": descriptor_found,
            })
    return matches


def contains_libraries(artifact: Path) -> bool:
    with tempfile.TemporaryDirectory(prefix="observation-native-probe-") as temporary_name:
        for _, path in component_files(artifact, Path(temporary_name)):
            with zipfile.ZipFile(path) as apk:
                if any(name.startswith("lib/") and name.endswith(".so") for name in apk.namelist()):
                    return True
    return False


def enrich_row(row: dict, apk_directory: Path, native_dir: Path, *, specs: list[FunctionSpec], apkeep: Path, apkeep_ini: Path, allow_download: bool, version_reader=apk_version) -> dict:
    enriched = dict(row)
    enriched.pop("native_audio_matches", None)
    enriched.update({
        "native_audio_evidence": None, "native_analysis_status": "skipped",
        "native_so_count": None, "native_abis": [], "native_artifact": None,
        "native_artifact_sha256": None, "native_apk_version": None, "native_version_mismatch": None,
        "native_java_artifact_verified": None, "native_jni_matches": [],
    })
    if row.get("status") != "native_only" and (row.get("status", "ok") != "ok" or row.get("static_microphone_evidence") != 0):
        enriched["native_analysis_status"] = "skipped_java_evidence" if row.get("status", "ok") == "ok" else "skipped_java_scan"
        return enriched

    LOGGER.info("Scanning native libraries for %s", row["pkg"])

    try:
        artifact = Path(row["artifact"]) if row.get("artifact") else (
            local_artifact(row["pkg"], apk_directory, split_apks=True)
            or local_artifact(row["pkg"], apk_directory)
        )
        if artifact is None:
            try:
                artifact, _ = acquire(row["pkg"], apk_directory, apkeep, apkeep_ini=apkeep_ini, allow_download=allow_download, split_apks=True)
            except (OSError, RuntimeError, ValueError) as split_error:
                if row.get("status") != "native_only":
                    raise
                LOGGER.info("%s split bundle unavailable; trying a single APK", row["pkg"])
                try:
                    artifact, _ = acquire(row["pkg"], apk_directory, apkeep, apkeep_ini=apkeep_ini, allow_download=allow_download, split_apks=False)
                except (OSError, RuntimeError, ValueError) as apk_error:
                    raise RuntimeError(f"Split bundle: {split_error}; single APK: {apk_error}") from apk_error
    except (OSError, RuntimeError, ValueError) as error:
        enriched.update({"native_analysis_status": "download_error", "native_error": str(error)})
        LOGGER.error("%s native download failed: %s", row["pkg"], error)
        return enriched
    try:
        if row.get("artifact_sha256") and artifact_sha256(artifact) != row["artifact_sha256"]:
            raise ValueError(f"APK changed since Java scan: {artifact}")
        enriched["native_java_artifact_verified"] = bool(row.get("artifact_sha256"))
        has_libraries = contains_libraries(artifact)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        enriched.update({"native_analysis_status": "scan_error", "native_error": str(error)})
        LOGGER.error("%s native precheck failed: %s", row["pkg"], error)
        return enriched

    if not has_libraries:
        try:
            artifact, _ = acquire(row["pkg"], apk_directory, apkeep, apkeep_ini=apkeep_ini, allow_download=allow_download, split_apks=True)
        except (OSError, RuntimeError, ValueError) as error:
            enriched.update({"native_analysis_status": "download_error", "native_error": str(error)})
            LOGGER.error("%s native split download failed: %s", row["pkg"], error)
            return enriched

    enriched["native_artifact"] = str(artifact.resolve())
    try:
        enriched["native_artifact_sha256"] = artifact_sha256(artifact)
        libraries = extract_libraries(artifact, native_dir, row["pkg"])
        enriched["native_so_count"] = len(libraries)
        enriched["native_abis"] = sorted({library["abi"] for library in libraries})
        enriched["native_apk_version"] = version_reader(artifact)
        java_version = row.get("apk_version")
        native_version = enriched["native_apk_version"]
        enriched["native_version_mismatch"] = str(java_version) != native_version if java_version is not None and native_version is not None else None
        found_audio = False
        for library in libraries:
            found_audio |= bool(elf_matches(library["path"]))
            for candidate in jni_candidates(library["path"], specs):
                enriched["native_jni_matches"].append({
                    **candidate, "library": Path(library["apk_path"]).name,
                    "component": library["component"], "abi": library["abi"],
                })
        enriched["native_audio_evidence"] = int(found_audio or bool(enriched["native_jni_matches"]))
        enriched["native_analysis_status"] = "ok" if libraries else "no_native_libraries"
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        enriched.update({"native_analysis_status": "scan_error", "native_error": str(error)})
        LOGGER.error("%s native scan failed: %s", row["pkg"], error)
    LOGGER.info("%s native status=%s evidence=%s", row["pkg"], enriched["native_analysis_status"], enriched["native_audio_evidence"])
    return enriched


def native_one(row: dict, apk_directory: Path = DEFAULT_APK_DIRECTORY, *, specs: list[FunctionSpec] | None = None, apkeep: Path = DEFAULT_APKEEP, apkeep_ini: Path = DEFAULT_APKEEP_INI, allow_download: bool = True, version_reader=apk_version) -> dict:
    package = row.get("pkg")
    if not isinstance(package, str) or not PACKAGE_NAME.fullmatch(package):
        raise ValueError("Missing or invalid package in scan result")
    if row.get("status") not in ("ok", "download_error", "scan_error", "unsupported_bundle", "native_only"):
        raise ValueError("Invalid status in scan result")
    if row.get("status") == "ok" and row.get("static_microphone_evidence") not in (0, 1):
        raise ValueError("Successful scan result lacks static evidence field")
    if row.get("status") == "native_only" and row.get("static_microphone_evidence") is not None:
        raise ValueError("Native-only result must not claim a Java scan result")
    if specs is None:
        specs, _ = load_catalog(DEFAULT_FUNCTIONS)
    with tempfile.TemporaryDirectory(prefix=f"observation-native-{package}-") as temporary:
        return enrich_row(row, apk_directory, Path(temporary), specs=specs, apkeep=apkeep, apkeep_ini=apkeep_ini, allow_download=allow_download, version_reader=version_reader)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--scan-result", type=Path)
    parser.add_argument("--apk-directory", type=Path, default=DEFAULT_APK_DIRECTORY)
    parser.add_argument("--functions", type=Path, default=DEFAULT_FUNCTIONS)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--apkeep", type=Path, default=DEFAULT_APKEEP)
    parser.add_argument("--apkeep-ini", type=Path, default=DEFAULT_APKEEP_INI)
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    args = parser.parse_args()
    configure_logging(args.log_level)
    if not PACKAGE_NAME.fullmatch(args.package):
        parser.error("Invalid package name")
    output = args.output or BASE / "results" / args.package / "native.json"
    try:
        if args.scan_result is None:
            row = {"pkg": args.package, "status": "native_only", "static_microphone_evidence": None}
        else:
            row = read_json(args.scan_result)
            if row.get("pkg") != args.package:
                raise ValueError("Scan result package does not match requested package")
        specs, _ = load_catalog(args.functions)
        result = native_one(row, args.apk_directory, specs=specs, apkeep=args.apkeep, apkeep_ini=args.apkeep_ini, allow_download=not args.local_only)
        write_json(output, result)
    except (OSError, ValueError, KeyError) as error:
        LOGGER.error("Cannot analyze native libraries for %s: %s", args.package, error)
        return 1
    return int(result["native_analysis_status"] in ("download_error", "scan_error"))


if __name__ == "__main__":
    raise SystemExit(main())
