"""Scan one application's APK for microphone function references."""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import logging
import re
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from downloadAPKS import BASE, DEFAULT_INPUT, PACKAGE_NAME, configure_logging, read_json, sample_packages, write_json

LOGGER = logging.getLogger(__name__)
DEFAULT_FUNCTIONS = BASE / "functions.json"


def require_scanner_dependencies() -> None:
    """Fail before downloading APKs if this Python cannot run the Java scanner."""
    try:
        import loguru  # noqa: F401
        import androguard.misc  # noqa: F401
    except ImportError as error:
        raise RuntimeError(
            f"Static scan dependencies are unavailable in {sys.executable}: {error}. "
            "Install MicAlign/Observation/requirements.txt into MicAlign/.venv."
        ) from error



@dataclass(frozen=True)
class FunctionSpec:
    identifier: str
    class_name: str
    method_name: str
    descriptor: Optional[str]
    regex: bool

    def patterns(self) -> Dict[str, str]:
        if self.regex:
            return {
                "classname": self.class_name,
                "methodname": self.method_name,
                "descriptor": self.descriptor or ".*",
            }

        return {
            "classname": exact_pattern(normalize_class_name(self.class_name)),
            "methodname": exact_pattern(self.method_name),
            "descriptor": (
                exact_pattern(self.descriptor) if self.descriptor else ".*"
            ),
        }

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.identifier,
            "class_name": self.class_name,
            "method_name": self.method_name,
            "descriptor": self.descriptor,
            "regex": self.regex,
        }


def exact_pattern(value: str) -> str:
    return "^" + re.escape(value) + "$"


def normalize_class_name(class_name: str) -> str:
    """Convert Java or slash notation to a Dalvik class descriptor."""
    class_name = class_name.strip()
    if class_name.startswith("L") and class_name.endswith(";"):
        return class_name

    class_name = class_name.replace(".", "/").strip("/")
    return f"L{class_name};"


def load_function_specs(json_path: Path) -> List[FunctionSpec]:
    try:
        data = json.loads(json_path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise ValueError(f"Function file does not exist: {json_path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in {json_path} at line {exc.lineno}, column {exc.colno}: "
            f"{exc.msg}"
        ) from exc

    entries = data.get("functions") if isinstance(data, dict) else data
    if not isinstance(entries, list) or not entries:
        raise ValueError(
            "The function JSON must be a non-empty list or an object containing "
            'a non-empty "functions" list.'
        )

    specs: List[FunctionSpec] = []
    identifiers = set()

    for index, entry in enumerate(entries):
        position = f"entry {index + 1}"
        if not isinstance(entry, dict):
            raise ValueError(f"{position} must be a JSON object.")

        class_name = entry.get("class_name", entry.get("class"))
        method_name = entry.get("method_name", entry.get("method"))
        descriptor = entry.get("descriptor")
        use_regex = entry.get("regex", False)

        if not isinstance(class_name, str) or not class_name.strip():
            raise ValueError(f"{position} requires a non-empty class_name.")
        if not isinstance(method_name, str) or not method_name.strip():
            raise ValueError(f"{position} requires a non-empty method_name.")
        if descriptor is not None and not isinstance(descriptor, str):
            raise ValueError(f"{position} descriptor must be a string or null.")
        if not isinstance(use_regex, bool):
            raise ValueError(f"{position} regex must be true or false.")

        default_id = (
            f"{class_name.strip()}->{method_name.strip()}"
            f"{descriptor.strip() if descriptor else ''}"
        )
        identifier = entry.get("id", default_id)
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError(f"{position} id must be a non-empty string.")
        identifier = identifier.strip()

        if identifier in identifiers:
            raise ValueError(f'Duplicate function id "{identifier}".')
        identifiers.add(identifier)

        spec = FunctionSpec(
            identifier=identifier,
            class_name=class_name.strip(),
            method_name=method_name.strip(),
            descriptor=descriptor.strip() if descriptor else None,
            regex=use_regex,
        )

        try:
            patterns = spec.patterns()
            for pattern in patterns.values():
                re.compile(pattern)
        except re.error as exc:
            raise ValueError(
                f'Invalid regular expression in function "{identifier}": {exc}'
            ) from exc

        specs.append(spec)

    return specs


def method_details(method: Any) -> Dict[str, Any]:
    return {
        "class_name": method.class_name,
        "method_name": method.name,
        "descriptor": method.descriptor,
        "external": method.is_external(),
        "full_name": method.full_name,
    }


def scan_function(analysis: Any, spec: FunctionSpec) -> Dict[str, Any]:
    matched_methods = []
    reference_count = 0

    methods = list(analysis.find_methods(**spec.patterns()))
    methods.sort(key=lambda method: method.full_name)

    for method in methods:
        references = []
        xrefs = sorted(
            method.get_xref_from(),
            key=lambda item: (
                item[1].class_name,
                item[1].name,
                item[1].descriptor,
                item[2],
            ),
        )

        for caller_class, caller_method, offset in xrefs:
            references.append(
                {
                    "caller_class": caller_class.name,
                    "caller_method": caller_method.name,
                    "caller_descriptor": caller_method.descriptor,
                    "caller_full_name": caller_method.full_name,
                    "offset": offset,
                    "offset_hex": f"0x{offset:x}",
                }
            )

        reference_count += len(references)
        matched_method = method_details(method)
        matched_method["reference_count"] = len(references)
        matched_method["references"] = references
        matched_methods.append(matched_method)

    return {
        "function": spec.as_dict(),
        "matched_method_count": len(matched_methods),
        "reference_count": reference_count,
        "matched_methods": matched_methods,
    }


def artifact_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bundle_members(path: Path) -> List[str]:
    try:
        with zipfile.ZipFile(path) as bundle:
            names = [n for n in bundle.namelist() if n.lower().endswith(".apk") and not n.endswith("/")]
            if not names:
                raise ValueError("XAPK contains no APK components")
            if any(n.startswith("/") or ".." in Path(n).parts for n in names):
                raise ValueError("XAPK contains unsafe component paths")
            return sorted(names, key=lambda n: ("config." in Path(n).name.lower(), n.lower()))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid XAPK archive") from exc


def scan_apk(apk_path: Path, specs: Sequence[FunctionSpec]) -> Dict[str, Any]:
    # Import here so signature parsing and pipeline tests do not require Androguard.
    from loguru import logger as androguard_logger
    from androguard.misc import AnalyzeAPK

    androguard_logger.disable("androguard")

    apk_path = apk_path.resolve()
    if apk_path.suffix.lower() not in (".apk", ".xapk"):
        raise ValueError(f"Unsupported artifact type: {apk_path.suffix}")

    components = []
    with tempfile.TemporaryDirectory(prefix="observation-xapk-") as temporary:
        if apk_path.suffix.lower() == ".apk":
            inputs = [(apk_path.name, apk_path)]
        else:
            inputs = []
            with zipfile.ZipFile(apk_path) as bundle:
                for index, name in enumerate(bundle_members(apk_path)):
                    extracted = Path(temporary) / f"component-{index}.apk"
                    with bundle.open(name) as source, extracted.open("wb") as target:
                        for chunk in iter(lambda: source.read(1024 * 1024), b""):
                            target.write(chunk)
                    inputs.append((name, extracted))

        for name, component_path in inputs:
            apk, _, analysis = AnalyzeAPK(str(component_path))
            components.append({
                "name": name,
                "package": apk.get_package(),
                "version": apk.get_androidversion_name(),
                "app_name": apk.get_app_name(),
                "function_results": [scan_function(analysis, spec) for spec in specs],
            })

    packages = {part["package"] for part in components}
    if len(packages) != 1 or not next(iter(packages)):
        raise ValueError("APK components have inconsistent or missing package names")
    primary = next((part for part in components if not Path(part["name"]).name.lower().startswith("config.")), components[0])
    matches = []
    for part in components:
        for result in part["function_results"]:
            if result["reference_count"]:
                matches.append({"component": part["name"], **result})
    return {
        "apk": str(apk_path),
        "sha256": artifact_sha256(apk_path),
        "package": primary["package"],
        "version": primary["version"],
        "app_name": primary["app_name"],
        "status": "ok",
        "static_microphone_evidence": int(bool(matches)),
        "reference_count": sum(match["reference_count"] for match in matches),
        "functions_with_references": len(matches),
        "matched_signatures": matches,
        "component_count": len(components),
        "components": [part["name"] for part in components],
    }


def load_catalog(path: Path = DEFAULT_FUNCTIONS) -> tuple[list[FunctionSpec], int]:
    catalog = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(catalog, dict) or not isinstance(catalog.get("version"), int):
        raise ValueError("Signature catalog requires an integer version")
    return load_function_specs(path), catalog["version"]


def sample_row(path: Path, package: str) -> dict:
    found = None
    for row in sample_packages(path):
        if row["pkg"] == package:
            found = row
    if found is None:
        raise ValueError(f"Package {package} is not in {path}")
    return found


def scan_one(sample: dict, download: dict, specs: Sequence[FunctionSpec], signature_version: int, *, scanner=scan_apk) -> dict:
    package = sample["pkg"]
    if download.get("pkg") != package:
        raise ValueError("Sample and download package IDs differ")
    started = time.monotonic()
    result = {
        "pkg": package, "metadata_version": str(sample["version"]) if sample.get("version") is not None else None,
        "signature_version": signature_version, "scanned_at": datetime.now(timezone.utc).isoformat(),
        "status": download.get("status"), "static_microphone_evidence": None,
        "downloaded_at": download.get("downloaded_at"),
        "download_elapsed_seconds": download.get("elapsed_seconds"),
    }
    if download.get("status") == "download_error":
        result.update({"error_type": download.get("error_type"), "error": download.get("error")})
    elif download.get("status") == "ok":
        artifact = Path(download["artifact"])
        result.update({"artifact": str(artifact.resolve()), "artifact_source": download["artifact_source"], "artifact_sha256": download["artifact_sha256"]})
        LOGGER.info("Scanning %s from %s", package, artifact)
        try:
            if artifact_sha256(artifact) != download["artifact_sha256"]:
                raise ValueError(f"APK changed since download: {artifact}")
            scan = scanner(artifact, specs)
            if scan["package"] != package:
                raise ValueError(f"APK package {scan['package']} does not match {package}")
            version = scan.get("version")
            result.update({
                "status": "ok", "static_microphone_evidence": scan["static_microphone_evidence"],
                "apk_version": version,
                "version_mismatch": result["metadata_version"] != str(version) if result["metadata_version"] and version else None,
                "reference_count": scan["reference_count"], "matched_signatures": scan["matched_signatures"],
                "components": scan["components"],
            })
            LOGGER.info("%s scan references=%s evidence=%s", package, result["reference_count"], result["static_microphone_evidence"])
        except Exception as error:
            status = "unsupported_bundle" if artifact.suffix.lower() == ".xapk" and isinstance(error, (zipfile.BadZipFile, ValueError)) else "scan_error"
            result.update({"status": status, "error_type": type(error).__name__, "error": str(error)})
            LOGGER.error("%s scan failed: %s", package, error)
        finally:
            gc.collect()
    else:
        raise ValueError(f"Invalid download status: {download.get('status')!r}")
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--download-result", type=Path)
    parser.add_argument("--sample-jsonl", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--functions", type=Path, default=DEFAULT_FUNCTIONS)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    args = parser.parse_args(argv)
    configure_logging(args.log_level)
    if not PACKAGE_NAME.fullmatch(args.package):
        parser.error("Invalid package name")
    download_path = args.download_result or BASE / "results" / args.package / "download.json"
    output = args.output or BASE / "results" / args.package / "scan.json"
    try:
        require_scanner_dependencies()
        specs, version = load_catalog(args.functions)
        result = scan_one(sample_row(args.sample_jsonl, args.package), read_json(download_path), specs, version)
        write_json(output, result)
    except (OSError, RuntimeError, ValueError, KeyError, json.JSONDecodeError) as error:
        LOGGER.error("Cannot scan %s: %s", args.package, error)
        return 1
    return int(result["status"] != "ok")


if __name__ == "__main__":
    raise SystemExit(main())
