"""Run download, Java scan, and conditional native analysis for one app."""

from __future__ import annotations

import argparse
import logging
from datetime import datetime, timezone
from pathlib import Path

from downloadAPKS import (BASE, DEFAULT_APKEEP, DEFAULT_APKEEP_INI, DEFAULT_APK_DIRECTORY,
                          DEFAULT_INPUT, PACKAGE_NAME, configure_logging, download_one, write_json)
from nativeAnalysis import native_one
from scanFunctionReferences import DEFAULT_FUNCTIONS, load_catalog, require_scanner_dependencies, sample_row, scan_one

LOGGER = logging.getLogger(__name__)


def cleanup_package(package: str, apk_directory: Path, artifacts: tuple[str, ...] = ()) -> dict:
    """Remove exact package files and explicitly recorded local variants."""
    deleted = []
    errors = []
    if apk_directory.exists():
        candidates = {apk_directory / f"{package}.apk", apk_directory / f"{package}.xapk"}
        for artifact in artifacts:
            path = Path(artifact)
            if path.parent.resolve() == apk_directory.resolve() and path.stem.startswith((package + "@", package + "-")):
                candidates.add(path)
        for path in sorted(candidates):
            if path.suffix.lower() not in (".apk", ".xapk"):
                continue
            try:
                if path.is_file() or path.is_symlink():
                    path.unlink()
                    deleted.append(str(path.absolute()))
            except OSError as error:
                errors.append(f"{path}: {error}")
    status = "error" if errors else "ok"
    LOGGER.info("%s cleanup status=%s deleted=%d", package, status, len(deleted))
    if errors:
        LOGGER.error("%s cleanup failed: %s", package, "; ".join(errors))
    result = {"cleanup_status": status, "cleanup_deleted": deleted, "cleaned_at": datetime.now(timezone.utc).isoformat()}
    if errors:
        result["cleanup_error"] = "; ".join(errors)
    return result


def observation_success(row: dict) -> bool:
    if row.get("cleanup_status") != "ok" or row.get("status") != "ok":
        return False
    if row.get("static_microphone_evidence") == 1:
        return True
    return row.get("static_microphone_evidence") == 0 and row.get("native_analysis_status") in ("ok", "no_native_libraries")


def run_one(package: str, sample: dict, apk_directory: Path = DEFAULT_APK_DIRECTORY, *,
            functions_json: Path = DEFAULT_FUNCTIONS, apkeep: Path = DEFAULT_APKEEP,
            apkeep_ini: Path = DEFAULT_APKEEP_INI, allow_download: bool = True,
            split_apks: bool = False, stage_directory: Path | None = None) -> dict:
    if not PACKAGE_NAME.fullmatch(package) or sample.get("pkg") != package:
        raise ValueError("Invalid or mismatched application package")
    stage_directory = stage_directory or BASE / "results" / package
    stage_directory.mkdir(parents=True, exist_ok=True)
    for name in ("download.json", "scan.json", "native.json"):
        (stage_directory / name).unlink(missing_ok=True)
    result: dict = {"pkg": package, "status": "pipeline_error", "static_microphone_evidence": None,
                    "native_audio_evidence": None, "native_analysis_status": "skipped_java_scan"}
    artifacts: list[str] = []
    LOGGER.info("Starting pipeline for %s", package)
    try:
        specs, signature_version = load_catalog(functions_json)
        download = download_one(package, apk_directory, apkeep, apkeep_ini=apkeep_ini,
                                allow_download=allow_download, split_apks=split_apks)
        if download.get("artifact"):
            artifacts.append(download["artifact"])
        write_json(stage_directory / "download.json", download)
        if download["status"] == "ok":
            scan = scan_one(sample, download, specs, signature_version)
            write_json(stage_directory / "scan.json", scan)
            result = scan
            if scan["status"] == "ok" and scan["static_microphone_evidence"] == 0:
                result = native_one(scan, apk_directory, specs=specs, apkeep=apkeep, apkeep_ini=apkeep_ini,
                                    allow_download=allow_download)
                if result.get("native_artifact"):
                    artifacts.append(result["native_artifact"])
                write_json(stage_directory / "native.json", result)
            else:
                result = {**scan, "native_audio_evidence": None,
                          "native_analysis_status": "skipped_java_evidence" if scan["status"] == "ok" else "skipped_java_scan"}
        else:
            result = {**download, "static_microphone_evidence": None, "native_audio_evidence": None,
                      "native_analysis_status": "skipped_java_scan"}
    except Exception as error:
        LOGGER.exception("%s pipeline failed", package)
        result = {**result, "status": "pipeline_error", "error_type": type(error).__name__, "error": str(error),
                  "static_microphone_evidence": None, "native_audio_evidence": None,
                  "native_analysis_status": "skipped_pipeline_error"}
    finally:
        try:
            result.update(cleanup_package(package, apk_directory, tuple(artifacts)))
        except OSError as error:
            LOGGER.exception("%s cleanup failed unexpectedly", package)
            result.update({"cleanup_status": "error", "cleanup_error": str(error)})
    result["observation_status"] = "ok" if observation_success(result) else "failed"
    LOGGER.info("Finished %s observation=%s static=%s native=%s", package, result["observation_status"],
                result.get("static_microphone_evidence"), result.get("native_audio_evidence"))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--apk-directory", type=Path, default=DEFAULT_APK_DIRECTORY)
    parser.add_argument("--functions", type=Path, default=DEFAULT_FUNCTIONS)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--stage-directory", type=Path)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--apkeep", type=Path, default=DEFAULT_APKEEP)
    parser.add_argument("--apkeep-ini", type=Path, default=DEFAULT_APKEEP_INI)
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--split-apks", action="store_true")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    args = parser.parse_args()
    if not PACKAGE_NAME.fullmatch(args.package):
        parser.error("Invalid package name")
    output = args.output or BASE / "results" / args.package / "observation.json"
    configure_logging(args.log_level, args.log_file or BASE / "logs" / f"{args.package}.log")
    try:
        require_scanner_dependencies()
        sample = sample_row(args.input, args.package)
        result = run_one(args.package, sample, args.apk_directory, functions_json=args.functions,
                         apkeep=args.apkeep, apkeep_ini=args.apkeep_ini, allow_download=not args.local_only,
                         split_apks=args.split_apks, stage_directory=args.stage_directory)
        write_json(output, result)
    except (OSError, RuntimeError, ValueError) as error:
        LOGGER.error("Cannot start %s: %s", args.package, error)
        return 1
    return int(result["observation_status"] != "ok")


if __name__ == "__main__":
    raise SystemExit(main())
