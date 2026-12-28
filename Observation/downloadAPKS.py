"""Acquire one application's APK or XAPK with apkeep."""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
DEFAULT_INPUT = BASE / "work/selected_input.jsonl"
DEFAULT_APK_DIRECTORY = BASE.parent / "apks"
DEFAULT_APKEEP = BASE / "tools/apkeep-x86_64-unknown-linux-gnu"
DEFAULT_APKEEP_INI = BASE.parent / "Secrets/apkeep.ini"
SUFFIXES = {".apk", ".xapk"}
PACKAGE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
LOGGER = logging.getLogger(__name__)


def configure_logging(level: str = "INFO", log_file: Path | None = None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    logging.basicConfig(level=getattr(logging, level.upper()), format="%(asctime)s %(levelname)s %(name)s: %(message)s", handlers=handlers, force=True)


def write_json(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False) as output:
        staged = Path(output.name)
        try:
            json.dump(row, output, ensure_ascii=False, allow_nan=False)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        except Exception:
            staged.unlink(missing_ok=True)
            raise
    os.replace(staged, path)


def read_json(path: Path) -> dict:
    row = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(row, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return row


def artifact_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sample_packages(sample_path: Path):
    seen = set()
    with sample_path.open(encoding="utf-8-sig") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"Expected a JSON object on line {line_number}")
            package = row.get("pkg")
            if not isinstance(package, str) or not package.strip():
                raise ValueError(f"Missing pkg on line {line_number}")
            package = package.strip()
            if not PACKAGE_NAME.fullmatch(package):
                raise ValueError(f"Invalid package name {package!r} on line {line_number}")
            if package in seen:
                raise ValueError(f"Duplicate package {package} on line {line_number}")
            seen.add(package)
            row["pkg"] = package
            yield row


def local_artifact(package: str, apk_directory: Path, *, split_apks: bool = False) -> Path | None:
    candidates = [p for p in apk_directory.glob(f"{package}*") if p.is_file() and p.suffix.lower() in SUFFIXES and (p.stem == package or p.stem.startswith((package + "@", package + "-")))]
    if split_apks:
        candidates = [p for p in candidates if p.suffix.lower() == ".xapk"]
    exact = [p for p in candidates if p.stem == package]
    if len(exact) == 1:
        return exact[0]
    if len(exact) == 2 and not split_apks:
        return next(p for p in exact if p.suffix.lower() == ".apk")
    if len(candidates) == 1:
        return candidates[0]
    if candidates:
        raise ValueError(f"Ambiguous local artifacts for {package}: {', '.join(str(p) for p in candidates)}")
    return None


def validate_google_config(apkeep_ini: Path) -> None:
    config = configparser.ConfigParser()
    if not config.read(apkeep_ini):
        raise FileNotFoundError(f"Google Play apkeep config not found: {apkeep_ini}")
    if not config.has_section("google") or not config.get("google", "email", fallback="").strip() or not config.get("google", "aas_token", fallback="").strip():
        raise ValueError(f"Google Play apkeep config needs [google] email and aas_token: {apkeep_ini}")


def acquire(package: str, apk_directory: Path, apkeep: Path = DEFAULT_APKEEP, *, apkeep_ini: Path = DEFAULT_APKEEP_INI, allow_download: bool = True, split_apks: bool = False) -> tuple[Path, str]:
    existing = local_artifact(package, apk_directory, split_apks=split_apks)
    if existing is not None:
        return existing, "local"
    if not allow_download:
        raise FileNotFoundError(f"No local {'XAPK' if split_apks else 'APK'} for {package}")
    validate_google_config(apkeep_ini)
    with tempfile.TemporaryDirectory(prefix="micalign-download-") as temporary:
        destination = Path(temporary)
        try:
            command = [str(apkeep), "-a", package, "-d", "google-play", "-i", str(apkeep_ini.resolve())]
            if split_apks:
                command.extend(["-o", "split_apk=true"])
            completed = subprocess.run(
                [*command, str(destination)],
                capture_output=True, text=True, timeout=300, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"apkeep failed for {package}: {exc}") from exc
        if completed.returncode:
            raise RuntimeError(f"apkeep failed for {package}: {completed.stderr.strip() or completed.stdout.strip()}")
        artifacts = [p for p in destination.iterdir() if p.is_file() and p.suffix.lower() in SUFFIXES]
        split_directory = destination / package
        if split_apks and split_directory.is_dir():
            components = sorted(p for p in split_directory.iterdir() if p.is_file() and p.suffix.lower() == ".apk")
            if len(components) < 2:
                raise RuntimeError(f"apkeep produced fewer than two split APK components for {package}")
            artifact = destination / f"{package}.xapk"
            with zipfile.ZipFile(artifact, "w", compression=zipfile.ZIP_STORED) as bundle:
                for component in components:
                    if not zipfile.is_zipfile(component):
                        raise RuntimeError(f"apkeep produced an invalid split APK: {component.name}")
                    bundle.write(component, arcname=component.name)
        elif len(artifacts) == 1:
            artifact = artifacts[0]
        else:
            raise RuntimeError(f"apkeep produced {len(artifacts)} APK/XAPK files for {package}; expected one")
        if not zipfile.is_zipfile(artifact):
            raise RuntimeError(f"apkeep produced an invalid APK/XAPK for {package}")
        if split_apks and artifact.suffix.lower() != ".xapk":
            raise RuntimeError(f"apkeep returned a single APK for {package}; no split APKs were available")
        apk_directory.mkdir(parents=True, exist_ok=True)
        target = apk_directory / f"{package}{artifact.suffix.lower()}"
        with tempfile.NamedTemporaryFile(dir=apk_directory, prefix=f".{package}.", suffix=".partial", delete=False) as staged:
            partial = Path(staged.name)
            try:
                with artifact.open("rb") as source:
                    shutil.copyfileobj(source, staged)
            except Exception:
                partial.unlink(missing_ok=True)
                raise
        try:
            os.replace(partial, target)
        except Exception:
            partial.unlink(missing_ok=True)
            raise
        return target, "google-play"


def download_one(package: str, apk_directory: Path = DEFAULT_APK_DIRECTORY, apkeep: Path = DEFAULT_APKEEP, *, apkeep_ini: Path = DEFAULT_APKEEP_INI, allow_download: bool = True, split_apks: bool = False) -> dict:
    if not PACKAGE_NAME.fullmatch(package):
        raise ValueError(f"Invalid package name: {package!r}")
    started = time.monotonic()
    result = {"pkg": package, "status": None, "downloaded_at": datetime.now(timezone.utc).isoformat()}
    LOGGER.info("Downloading or finding %s", package)
    try:
        artifact, source = acquire(package, apk_directory, apkeep, apkeep_ini=apkeep_ini, allow_download=allow_download, split_apks=split_apks)
        result.update({"status": "ok", "artifact": str(artifact.resolve()), "artifact_source": source, "artifact_sha256": artifact_sha256(artifact)})
    except (OSError, RuntimeError, ValueError) as error:
        result.update({"status": "download_error", "error_type": type(error).__name__, "error": str(error)})
        LOGGER.error("%s download failed: %s", package, error)
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    LOGGER.info("%s download status=%s", package, result["status"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--apk-directory", type=Path, default=DEFAULT_APK_DIRECTORY)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--apkeep", type=Path, default=DEFAULT_APKEEP)
    parser.add_argument("--apkeep-ini", type=Path, default=DEFAULT_APKEEP_INI)
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--split-apks", action="store_true", help="Download Google Play split APKs as XAPK bundles, including ABI splits; existing single APKs will not be reused")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    args = parser.parse_args()
    configure_logging(args.log_level)
    if not PACKAGE_NAME.fullmatch(args.package):
        parser.error("Invalid package name")
    output = args.output or BASE / "results" / args.package / "download.json"
    result = download_one(args.package, args.apk_directory, args.apkeep, apkeep_ini=args.apkeep_ini, allow_download=not args.local_only, split_apks=args.split_apks)
    write_json(output, result)
    return int(result["status"] != "ok")


if __name__ == "__main__":
    raise SystemExit(main())
