"""Run Observation in ordered batches, retaining skipped Play Store 404 apps."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import logging
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from downloadAPKS import (BASE, DEFAULT_APKEEP, DEFAULT_APKEEP_INI, DEFAULT_APK_DIRECTORY,
                          DEFAULT_INPUT, configure_logging, read_json, sample_packages, write_json)
from pipeline import cleanup_package, observation_success
from scanFunctionReferences import DEFAULT_FUNCTIONS, load_catalog, require_scanner_dependencies

LOGGER = logging.getLogger(__name__)
DEFAULT_OUTPUT = BASE.parent / "data/observation_results.jsonl"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def work_directory(output: Path) -> Path:
    if output.parent.resolve() == (BASE.parent / "data").resolve():
        return BASE / "work" / f"{output.name}.work"
    return output.parent / f"{output.name}.work"


def store_listing_404(sample: dict) -> bool:
    error = sample.get("declaration_error")
    prefix = "CrawlError: Metadata unavailable: "
    if not isinstance(error, str) or not error.startswith(prefix):
        return False
    attempts = error[len(prefix):].split("; ")
    return bool(attempts) and all(
        attempt.startswith("HTTP fetch failed for https://play.google.com/store/apps/details?")
        and ": 404 Client Error:" in attempt for attempt in attempts
    )


def skipped_store_result(package: str) -> dict:
    return {"pkg": package, "status": "store_listing_404", "observation_status": "skipped",
            "static_microphone_evidence": None, "native_audio_evidence": None,
            "native_analysis_status": None}


def valid_result(row: dict, package: str) -> bool:
    if row.get("pkg") != package:
        return False
    if row.get("status") == "store_listing_404":
        return (row.get("observation_status") == "skipped"
                and all(key in row and row[key] is None for key in
                        ("static_microphone_evidence", "native_audio_evidence",
                         "native_analysis_status")))
    if (row.get("observation_status") not in ("ok", "failed")
            or row.get("cleanup_status") not in ("ok", "error")
            or row.get("observation_status") != ("ok" if observation_success(row) else "failed")):
        return False
    status = row.get("status")
    static = row.get("static_microphone_evidence")
    native_status = row.get("native_analysis_status")
    native_evidence = row.get("native_audio_evidence")
    if status == "ok" and static == 1:
        return native_status == "skipped_java_evidence" and native_evidence is None
    if status == "ok" and static == 0:
        if native_status in ("ok", "no_native_libraries"):
            return native_evidence in (0, 1)
        return native_status in ("download_error", "scan_error") and native_evidence is None
    if status in ("download_error", "scan_error", "unsupported_bundle"):
        return static is None and native_status == "skipped_java_scan" and native_evidence is None
    return status == "pipeline_error" and static is None and native_status == "skipped_pipeline_error" and native_evidence is None


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False) as target:
        staged = Path(target.name)
        try:
            for row in rows:
                target.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
            target.flush()
            os.fsync(target.fileno())
        except Exception:
            staged.unlink(missing_ok=True)
            raise
    os.replace(staged, path)


def read_output(path: Path, samples: list[dict]) -> dict[str, dict]:
    if not path.exists():
        return {}
    by_package = {row["pkg"]: row for row in samples}
    results: dict[str, dict] = {}
    with path.open(encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            package = row.get("pkg") if isinstance(row, dict) else None
            if package not in by_package or package in results:
                raise ValueError(f"Unknown or duplicate package in existing output line {number}")
            if any(row.get(key) != value for key, value in by_package[package].items()):
                raise ValueError(f"Input fields differ in existing output for {package}")
            if not valid_result(row, package):
                raise ValueError(f"Invalid existing observation result for {package}")
            results[package] = {key: value for key, value in row.items() if key not in by_package[package] or key == "pkg"}
    return results


def initialize_work(input_path: Path, output_path: Path, root: Path) -> None:
    manifest_path = root / "manifest.json"
    expected = {"input": str(input_path.resolve()), "input_sha256": file_sha256(input_path)}
    if manifest_path.exists():
        actual = read_json(manifest_path)
        if actual != expected:
            raise ValueError("Existing output belongs to a different input file or changed input contents")
    elif output_path.exists():
        raise ValueError("Existing output has no matching resume manifest; choose a new --output path")
    else:
        root.mkdir(parents=True, exist_ok=True)
        write_json(manifest_path, expected)


def checkpoint_path(root: Path, package: str) -> Path:
    return root / "checkpoints" / f"{package}.json"


def pending_path(root: Path, package: str) -> Path:
    return root / "pending" / f"{package}.json"


def load_saved(root: Path, samples: list[dict], output_rows: dict[str, dict]) -> tuple[dict[str, dict], set[str]]:
    saved = dict(output_rows)
    interrupted = set()
    for sample in samples:
        package = sample["pkg"]
        checkpoint = checkpoint_path(root, package)
        pending = pending_path(root, package)
        if checkpoint.exists():
            row = read_json(checkpoint)
            if not valid_result(row, package):
                raise ValueError(f"Invalid checkpoint for {package}")
            saved[package] = row
        if pending.exists():
            marker = read_json(pending)
            if not isinstance(marker.get("attempt"), str):
                raise ValueError(f"Invalid pending attempt for {package}")
            attempt_path = Path(marker["attempt"])
            if not attempt_path.resolve().is_relative_to((root / "attempts" / package).resolve()):
                raise ValueError(f"Invalid pending attempt path for {package}")
            if attempt_path.is_file():
                try:
                    row = read_json(attempt_path)
                except (OSError, ValueError, json.JSONDecodeError):
                    row = None
                if row is not None and valid_result(row, package):
                    write_json(checkpoint, row)
                    saved[package] = row
                    pending.unlink()
                    attempt_path.unlink(missing_ok=True)
                    LOGGER.info("Recovered completed worker %s", package)
                    continue
            interrupted.add(package)
            LOGGER.warning("Interrupted worker for %s will be rescheduled", package)
    return saved, interrupted


def save_output(output_path: Path, samples: list[dict], saved: dict[str, dict]) -> None:
    write_jsonl(output_path, [{**sample, **saved[sample["pkg"]]} for sample in samples if sample["pkg"] in saved])


def worker_failure(package: str, apk_directory: Path, reason: str) -> dict:
    row = {"pkg": package, "status": "pipeline_error", "error_type": "WorkerError", "error": reason,
           "static_microphone_evidence": None, "native_audio_evidence": None,
           "native_analysis_status": "skipped_pipeline_error", "observation_status": "failed"}
    try:
        row.update(cleanup_package(package, apk_directory))
    except OSError as error:
        row.update({"cleanup_status": "error", "cleanup_error": str(error)})
    return row


def stop_worker(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def process_batch(packages: list[str], root: Path, input_path: Path, apk_directory: Path,
                  functions_json: Path, apkeep: Path, apkeep_ini: Path, local_only: bool,
                  split_apks: bool, timeout: float, log_level: str) -> dict[str, dict]:
    active = {}
    failures = {}
    LOGGER.info("Starting batch: %s", ", ".join(packages))
    try:
        for package in packages:
            attempt = root / "attempts" / package / f"{uuid.uuid4().hex}.json"
            attempt.parent.mkdir(parents=True, exist_ok=True)
            write_json(pending_path(root, package), {"attempt": str(attempt)})
            log_path = root / "logs" / f"{package}.process.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            command = [sys.executable, str(BASE / "pipeline.py"), package, "--input", str(input_path),
                       "--apk-directory", str(apk_directory), "--functions", str(functions_json),
                       "--apkeep", str(apkeep), "--apkeep-ini", str(apkeep_ini), "--output", str(attempt),
                       "--stage-directory", str(root / "stages" / package),
                       "--log-file", str(root / "logs" / f"{package}.log"), "--log-level", log_level]
            if local_only:
                command.append("--local-only")
            if split_apks:
                command.append("--split-apks")
            try:
                with log_path.open("a", encoding="utf-8") as log:
                    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                active[package] = (process, attempt, time.monotonic())
                LOGGER.info("Started %s pid=%s", package, process.pid)
            except OSError as error:
                failures[package] = f"Cannot start worker: {error}"
        remaining = set(active)
        timed_out = set()
        while remaining:
            for package in list(remaining):
                process, _, started = active[package]
                if process.poll() is not None:
                    remaining.remove(package)
                elif time.monotonic() - started > timeout:
                    stop_worker(process)
                    timed_out.add(package)
                    remaining.remove(package)
                    LOGGER.error("%s worker timed out", package)
            if remaining:
                time.sleep(0.2)
    except BaseException:
        for process, _, _ in active.values():
            stop_worker(process)
        raise

    results = {}
    for package in packages:
        if package in failures:
            row = worker_failure(package, apk_directory, failures[package])
        else:
            process, attempt, _ = active[package]
            if package in timed_out:
                row = worker_failure(package, apk_directory, f"Worker exceeded {timeout:g} seconds")
            else:
                try:
                    row = read_json(attempt)
                    if not valid_result(row, package):
                        raise ValueError("Worker returned an invalid result")
                    if process.returncode == 0 and row["observation_status"] != "ok":
                        raise ValueError("Worker exit code and result disagree")
                    if process.returncode != 0 and row["observation_status"] != "failed":
                        raise ValueError("Worker exit code and result disagree")
                except (OSError, ValueError, json.JSONDecodeError) as error:
                    row = worker_failure(package, apk_directory, f"Worker exit={process.returncode}: {error}")
            attempt.unlink(missing_ok=True)
        write_json(checkpoint_path(root, package), row)
        pending_path(root, package).unlink(missing_ok=True)
        results[package] = row
        LOGGER.info("%s result=%s", package, row["observation_status"])
    LOGGER.info("Finished batch: %s", ", ".join(packages))
    return results


def run(input_path: Path = DEFAULT_INPUT, output_path: Path = DEFAULT_OUTPUT, *, processes: int = 1,
        retry_all: bool = False, apk_directory: Path = DEFAULT_APK_DIRECTORY,
        functions_json: Path = DEFAULT_FUNCTIONS, apkeep: Path = DEFAULT_APKEEP,
        apkeep_ini: Path = DEFAULT_APKEEP_INI, local_only: bool = False,
        split_apks: bool = False, worker_timeout: float = 3600, log_level: str = "INFO") -> dict[str, int]:
    if processes < 1 or worker_timeout <= 0:
        raise ValueError("--processes and --worker-timeout must be positive")
    input_path, output_path = input_path.resolve(), output_path.resolve()
    if input_path == output_path:
        raise ValueError("Input and output paths must differ")
    samples = list(sample_packages(input_path))
    load_catalog(functions_json)
    require_scanner_dependencies()
    root = work_directory(output_path)
    root.mkdir(parents=True, exist_ok=True)
    with (root / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("Another batch coordinator is using this output") from error
        initialize_work(input_path, output_path, root)
        saved, interrupted = load_saved(root, samples, read_output(output_path, samples))
        for sample in samples:
            if store_listing_404(sample):
                package = sample["pkg"]
                skipped = skipped_store_result(package)
                if saved.get(package) != skipped:
                    write_json(checkpoint_path(root, package), skipped)
                saved[package] = skipped
                interrupted.discard(package)
                pending_path(root, package).unlink(missing_ok=True)
        for package, row in list(saved.items()):
            if row.get("observation_status") == "skipped":
                continue
            if row.get("cleanup_status") != "ok":
                cleanup = cleanup_package(package, apk_directory, tuple(str(row[key]) for key in ("artifact", "native_artifact") if row.get(key)))
                row.update(cleanup)
                row["observation_status"] = "ok" if observation_success(row) else "failed"
                write_json(checkpoint_path(root, package), row)
                saved[package] = row
        save_output(output_path, samples, saved)
        eligible = [sample["pkg"] for sample in samples if not store_listing_404(sample)
                    and (sample["pkg"] in interrupted or sample["pkg"] not in saved
                         or (retry_all and saved[sample["pkg"]]["observation_status"] == "failed"))]
        LOGGER.info("Input apps=%d scheduled=%d processes=%d retry_all=%s", len(samples), len(eligible), processes, retry_all)
        for offset in range(0, len(eligible), processes):
            batch = eligible[offset:offset + processes]
            results = process_batch(batch, root, input_path, apk_directory, functions_json, apkeep,
                                    apkeep_ini, local_only, split_apks, worker_timeout, log_level)
            saved.update(results)
            save_output(output_path, samples, saved)
        counts = {"total": len(samples), "successful": sum(r["observation_status"] == "ok" for r in saved.values()),
                  "failed": sum(r["observation_status"] == "failed" for r in saved.values()),
                  "skipped": sum(r["observation_status"] == "skipped" for r in saved.values())}
        LOGGER.info("Completed output=%s counts=%s", output_path, counts)
        return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, nargs="?", default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--processes", type=int, default=1)
    parser.add_argument("--retry-all", action="store_true", help="Retry saved failed observations once; successful results stay skipped")
    parser.add_argument("--apk-directory", type=Path, default=DEFAULT_APK_DIRECTORY)
    parser.add_argument("--functions", type=Path, default=DEFAULT_FUNCTIONS)
    parser.add_argument("--apkeep", type=Path, default=DEFAULT_APKEEP)
    parser.add_argument("--apkeep-ini", type=Path, default=DEFAULT_APKEEP_INI)
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--split-apks", action="store_true")
    parser.add_argument("--worker-timeout", type=float, default=3600)
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    args = parser.parse_args()
    configure_logging(args.log_level, work_directory(args.output.resolve()) / "coordinator.log")
    try:
        counts = run(args.input, args.output, processes=args.processes, retry_all=args.retry_all,
                     apk_directory=args.apk_directory, functions_json=args.functions, apkeep=args.apkeep,
                     apkeep_ini=args.apkeep_ini, local_only=args.local_only, split_apks=args.split_apks,
                     worker_timeout=args.worker_timeout, log_level=args.log_level)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        LOGGER.error("Batch failed: %s", error)
        return 2
    print(f"{counts['successful']} successful, {counts['failed']} failed, {counts['total']} total")
    return int(counts["failed"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
