#!/usr/bin/env python3
"""Install and explore observation JSONL apps, checkpointing dynamic evidence."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from explore_app import (ANALYSIS_TIMEOUT_SECONDS, CREDENTIAL_STORE,
                         GOOGLE_PASSWORD_FILE, explore_one)
from frida_server import ensure_frida_server
from install_app import DEVICE, PACKAGE, adb, decoded_label, install_one, installer_source
from runtime_paths import WORK, local_ref, resolve_ref, validate_runtime

DEFAULT_INPUT = WORK / "candidate_input.jsonl"
LOG = logging.getLogger("run_dynamic_analysis")
RESUME_MODES = ("untouched", "include-failed", "retry-transient")


def audio_evidence_from_permission(row: dict) -> int | None:
    """Encode a checked RECORD_AUDIO grant without inferring an API call."""
    granted = row.get("dynamicRequestedPermission")
    if granted is True:
        return 1
    if granted is False:
        return 0
    return None

TRANSIENT_ERRORS = (
    ("ADB device unavailable", re.compile(
        r"adb: device .+ not found|device .+ offline|no devices/emulators found|"
        r"device .+ not found|device offline", re.I)),
    ("Android service unavailable", re.compile(
        r"can't find service: package|too early to start activity", re.I)),
    ("Frida unavailable", re.compile(
        r"need Gadget to attach on jailed Android|unable to connect to remote frida-server|"
        r"could not (?:check|start) frida-server|frida-server did not start", re.I)),
    ("network or remote service unavailable", re.compile(
        r"\b(?:APIConnectionError|ConnectError|ConnectionError|ConnectTimeout|ReadTimeout|"
        r"TimeoutException|NetworkError|socket\.gaierror)\b|"
        r"temporary failure in name resolution|name or service not known|"
        r"network is unreachable|connection refused|"
        r"\b(?:HTTP(?: status)?|status code)\s*[:=]?\s*(?:429|5\d\d)\b", re.I)),
)
TOOL_EXCEPTION_LINE = re.compile(
    r"^\s*(?:(?:[\w.]+(?:Error|Exception|Timeout)):\s|"
    r"(?:\d{4}-\d\d-\d\d[^\n]*\s)?(?:ERROR|CRITICAL)\s|"
    r"Failed to (?:spawn|attach):|RuntimeError:)", re.I,
)


def transient_reason(message: object) -> str | None:
    if not isinstance(message, str):
        return None
    for reason, pattern in TRANSIENT_ERRORS:
        if pattern.search(message):
            return reason
    return None


def log_transient_reason(path_value: object, *, attempt_marker: str | None = None) -> str | None:
    """Use only tool exception lines; app and UI narrative is not retry evidence."""
    if not isinstance(path_value, str) or not path_value:
        return None
    path = resolve_ref(path_value)
    if not path.is_file():
        return None
    try:
        reason = None
        saw_marker = attempt_marker is None
        with path.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                if attempt_marker is not None and attempt_marker in line:
                    saw_marker = True
                    reason = None
                    continue
                if TOOL_EXCEPTION_LINE.search(line):
                    reason = transient_reason(line) or reason
        return reason if saw_marker else None
    except OSError as error:
        LOG.warning("Could not inspect retry evidence in %s: %s", path, error)
    return None


def retry_decision(row: dict) -> tuple[str | None, str]:
    """Return (full/cleanup/skip, reason) for retry-transient mode."""
    if "dynamicInstallStatus" not in row and "dynamicExplorationStatus" not in row:
        return "full", "never attempted"

    if row.get("dynamicExplorationStatus") == "completed":
        if row.get("dynamicUninstallStatus") == "failed":
            reason = transient_reason(row.get("dynamicUninstallError"))
            if reason:
                return "cleanup", f"dynamicUninstallError: {reason}"
        reason = transient_reason(row.get("dynamicGrantedPermissionsError"))
        if reason:
            return "cleanup", f"dynamicGrantedPermissionsError: {reason}"
        return None, "completed or cleanup failure is not transient"

    if row.get("dynamicInstallStatus") == "failed":
        error_field, log_field = "dynamicInstallError", "dynamicInstallLog"
    elif row.get("dynamicExplorationStatus") == "failed":
        error_field, log_field = "dynamicExplorationError", "dynamicMobileRunLog"
    else:
        return None, "attempted without a retryable failure"

    reason = transient_reason(row.get(error_field))
    if reason is None:
        marker = "current installer=" if log_field == "dynamicInstallLog" else None
        reason = log_transient_reason(row.get(log_field), attempt_marker=marker)
    if reason is None and error_field == "dynamicExplorationError":
        reason = log_transient_reason(row.get("dynamicFridaLog"), attempt_marker="Spawning `")
    if reason:
        return "full", f"{error_field}: {reason}"
    return None, "failure is not identifiable as transient infrastructure"


def configure_logging(log_dir: Path) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "coordinator.log"
    LOG.setLevel(logging.INFO)
    for handler in LOG.handlers:
        handler.close()
    LOG.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.StreamHandler(), logging.FileHandler(path, encoding="utf-8")):
        handler.setFormatter(formatter)
        LOG.addHandler(handler)
    return path


def load_rows(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8-sig") as source:
        for number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"Invalid JSONL line {number}: {error}") from error
            if not isinstance(row, dict) or not PACKAGE.fullmatch(str(row.get("pkg", ""))):
                raise ValueError(f"Invalid package on JSONL line {number}")
            rows.append(row)
    if len({row["pkg"] for row in rows}) != len(rows):
        raise ValueError("Duplicate package IDs in JSONL")
    return rows


def checkpoint(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         prefix=f".{path.name}.", delete=False) as output:
            temporary = Path(output.name)
            for row in rows:
                output.write(json.dumps(row, ensure_ascii=False) + "\n")
            output.flush()
            os.fsync(output.fileno())
        if path.exists():
            temporary.chmod(stat.S_IMODE(path.stat().st_mode))
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def uninstall_app(package: str, device: str) -> None:
    """Remove a processed app, including an installation that was not verified."""
    if installer_source(package, device) is None:
        return
    output = adb(device, "shell", "pm", "uninstall", package)
    if "Success" not in output.splitlines():
        raise RuntimeError(f"Uninstall did not report success: {output.strip()}")
    if installer_source(package, device) is not None:
        raise RuntimeError(f"Package {package} is still installed after uninstall")


def granted_permissions(package: str, device: str) -> list[str]:
    """Read the app's currently granted install and runtime permissions."""
    if installer_source(package, device) is None:
        return []
    dump = adb(device, "shell", "dumpsys", "package", package)
    return sorted(set(re.findall(
        r"^\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+): granted=true(?:[,\s]|$)",
        dump, flags=re.MULTILINE)))


def run(input_path: Path, output_path: Path, *, device: str = DEVICE,
        retries: int = 2, package: str | None = None, limit: int | None = None,
        resume_mode: str = "include-failed",
        log_dir: Path = WORK / "logs", install_steps: int = 80,
        explore_steps: int = 120, explore_timeout: int = ANALYSIS_TIMEOUT_SECONDS,
        idle_timeout: int | None = None, credential_store: Path = CREDENTIAL_STORE,
        google_password_file: Path = GOOGLE_PASSWORD_FILE) -> int:
    if idle_timeout is None:
        idle_timeout = explore_timeout
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output must differ")
    if resume_mode not in RESUME_MODES:
        raise ValueError(f"Invalid resume mode: {resume_mode}")
    log_path = configure_logging(log_dir)
    source_rows = load_rows(input_path)
    if package is not None and package not in {row["pkg"] for row in source_rows}:
        raise ValueError(f"Package {package} is absent from {input_path}")
    if output_path.exists():
        rows = load_rows(output_path)
        if [row["pkg"] for row in rows] != [row["pkg"] for row in source_rows]:
            raise ValueError("Existing output package order differs from input")
        # Fresh source properties take precedence, while dynamic results survive resume.
        dynamic_keys = ("downloadedThroughPlaystore", "dynamic")
        rows = [{**source, **{key: value for key, value in previous.items()
                              if key.startswith(dynamic_keys)}}
                for source, previous in zip(source_rows, rows)]
    else:
        rows = source_rows
    for row in rows:
        row["dynamic_audio_evidence"] = audio_evidence_from_permission(row)
    checkpoint(output_path, rows)
    selected = 0
    failures = 0
    frida_checked = False
    for row in rows:
        pkg = row["pkg"]
        if package is not None and pkg != package:
            continue
        if resume_mode == "retry-transient":
            action, reason = retry_decision(row)
            if action is None:
                LOG.info("%s: skipping: %s", pkg, reason)
                continue
        else:
            if (resume_mode == "untouched" and
                    ("dynamicInstallStatus" in row or "dynamicExplorationStatus" in row)):
                LOG.info("%s: already attempted; skipping", pkg)
                continue
            if (row.get("dynamicExplorationStatus") == "completed"
                    and row.get("dynamicPlayStoreVerified") is True
                    and row.get("dynamicUninstallStatus") != "failed"):
                LOG.info("%s: already completed; skipping", pkg)
                continue
            action, reason = "full", "selected by existing resume mode"
        if limit is not None and selected >= limit:
            break
        selected += 1
        LOG.info("%s: selected for %s: %s", pkg, action, reason)
        if action == "cleanup":
            cleanup_failed = False
            if transient_reason(row.get("dynamicGrantedPermissionsError")):
                try:
                    row["dynamicGrantedPermissions"] = granted_permissions(pkg, device)
                    row["dynamicGrantedPermissionsError"] = None
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                    row["dynamicGrantedPermissionsError"] = str(error)
                    cleanup_failed = True
                    LOG.error("%s: permission recheck failed: %s", pkg, error)
            if row.get("dynamicUninstallStatus") == "failed":
                try:
                    uninstall_app(pkg, device)
                    row["dynamicUninstallStatus"] = "completed"
                    row["dynamicUninstallError"] = None
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                    row["dynamicUninstallError"] = str(error)
                    cleanup_failed = True
                    LOG.error("%s: uninstall retry failed: %s", pkg, error)
            checkpoint(output_path, rows)
            failures += int(cleanup_failed)
            continue
        if not frida_checked:
            LOG.info("frida-server ready on %s with pid=%s", device, ensure_frida_server(device))
            frida_checked = True
        LOG.info("%s: beginning; retries=%s", pkg, retries)
        try:
            label = decoded_label(row)
        except ValueError as error:
            row.update(dynamicInstallStatus="failed", dynamicInstallError=str(error),
                       dynamicExplorationStatus="skipped", dynamicRequestedPermission=None,
                       dynamic_audio_evidence=None)
            failures += 1
            checkpoint(output_path, rows)
            LOG.error("%s: %s", pkg, error)
            continue
        row.update(dynamicInstallStatus="failed", dynamicInstallError=None,
                   dynamicInstallAttempts=0, dynamicPlayStoreVerified=False,
                   dynamicExplorationStatus="skipped", dynamicExplorationError=None,
                   dynamicExplorationAttempts=0, dynamicRequestedPermission=None,
                   dynamic_audio_evidence=None,
                   dynamicHookTriggered=None, dynamicHookIds=[], dynamicTrajectoryPath=None,
                   dynamicCoordinatorLog=local_ref(log_path), dynamicUninstallStatus=None,
                   dynamicUninstallError=None, dynamicGrantedPermissions=[],
                   dynamicGrantedPermissionsError=None)
        try:
            installed = False
            for attempt in range(1, retries + 2):
                row["dynamicInstallAttempts"] = attempt
                outcome = install_one(pkg, label, device, steps=install_steps, log_dir=log_dir)
                row["dynamicInstallLog"] = local_ref(outcome["log"])
                row["dynamicInstallError"] = outcome["error"]
                installed = outcome["verified"]
                LOG.info("%s: installation attempt %s verified=%s error=%s", pkg, attempt,
                         installed, outcome["error"])
                if installed:
                    break
            row["dynamicPlayStoreVerified"] = installed
            row["downloadedThroughPlaystore"] = installed
            row["dynamicInstallStatus"] = "completed" if installed else "failed"
            if installed:
                hook_ids: set[str] = set()
                checked_grant = False
                granted = False
                for attempt in range(1, retries + 2):
                    row["dynamicExplorationAttempts"] = attempt
                    outcome = explore_one(pkg, device, attempt=attempt, log_dir=log_dir,
                                          trajectory_root=log_dir / "trajectories",
                                          steps=explore_steps, timeout=explore_timeout,
                                          idle_timeout=idle_timeout,
                                          credential_store=credential_store,
                                          google_password_file=google_password_file)
                    hook_ids.update(outcome["hook_ids"])
                    if outcome["granted"] is not None:
                        checked_grant = True
                        granted |= outcome["granted"]
                    if outcome["trajectory"] is not None:
                        row["dynamicTrajectoryPath"] = local_ref(outcome["trajectory"])
                    row["dynamicExplorationLog"] = local_ref(outcome["log"])
                    row["dynamicFridaLog"] = local_ref(outcome["frida_log"])
                    row["dynamicMobileRunLog"] = local_ref(outcome["mobilerun_log"])
                    row["dynamicExplorationError"] = outcome["error"]
                    LOG.info("%s: exploration attempt %s completed=%s grant=%s hooks=%s error=%s",
                             pkg, attempt, outcome["completed"], outcome["granted"],
                             outcome["hook_ids"], outcome["error"])
                    if outcome["completed"]:
                        row["dynamicExplorationStatus"] = "completed"
                        row["dynamicExplorationError"] = None
                        break
                else:
                    row["dynamicExplorationStatus"] = "failed"
                row["dynamicHookIds"] = sorted(hook_ids)
                row["dynamicHookTriggered"] = bool(hook_ids) if row["dynamicExplorationStatus"] == "completed" else (True if hook_ids else None)
                row["dynamicRequestedPermission"] = granted if checked_grant else None
                row["dynamic_audio_evidence"] = audio_evidence_from_permission(row)
            if row["dynamicExplorationStatus"] != "completed":
                failures += 1
        finally:
            try:
                row["dynamicGrantedPermissions"] = granted_permissions(pkg, device)
                LOG.info("%s: granted permissions=%s", pkg, row["dynamicGrantedPermissions"])
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                row["dynamicGrantedPermissionsError"] = str(error)
                failures += 1
                LOG.error("%s: granted permission check failed: %s", pkg, error)
            try:
                uninstall_app(pkg, device)
                row["dynamicUninstallStatus"] = "completed"
                LOG.info("%s: removed from device %s", pkg, device)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                row["dynamicUninstallStatus"] = "failed"
                row["dynamicUninstallError"] = str(error)
                failures += 1
                LOG.error("%s: uninstall failed: %s", pkg, error)
            checkpoint(output_path, rows)
            LOG.info("%s: checkpointed to %s; status=%s", pkg, output_path,
                     row["dynamicExplorationStatus"])
    LOG.info("Finished: selected=%s failures=%s output=%s", selected, failures, output_path)
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--device", default=DEVICE)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--package", help="Process just this package")
    parser.add_argument("--limit", type=int, help="Maximum selected apps to process")
    parser.add_argument("--resume-mode", choices=RESUME_MODES,
                        default="include-failed",
                        help="untouched: new apps; include-failed: all failures; "
                             "retry-transient: new apps and infrastructure failures "
                             "(default: include-failed)")
    parser.add_argument("--log-dir", type=Path, default=WORK / "logs")
    parser.add_argument("--install-steps", type=int, default=80)
    parser.add_argument("--explore-steps", type=int, default=120,
                        help="Maximum MobileRun steps per exploration attempt (default: 120)")
    parser.add_argument("--explore-timeout", type=int, default=ANALYSIS_TIMEOUT_SECONDS,
                        help="Seconds per exploration attempt (default: 3600)")
    parser.add_argument("--idle-timeout", type=int,
                        help="Seconds without MobileRun output (default: --explore-timeout)")
    parser.add_argument("--credential-store", type=Path, default=CREDENTIAL_STORE,
                        help="Private JSON store for stable app-specific test credentials")
    parser.add_argument("--google-password-file", type=Path, default=GOOGLE_PASSWORD_FILE,
                        help="Owner-readable file with the tester Google password")
    args = parser.parse_args()
    if args.retries < 0 or any(value is not None and value < 1 for value in
                               (args.limit, args.install_steps, args.explore_steps,
                                args.explore_timeout, args.idle_timeout)):
        parser.error("retries must be nonnegative and limits, steps and timeout positive")
    output = args.output or args.input.with_name(args.input.stem + "_dynamic.jsonl")
    try:
        validate_runtime()
        return run(args.input, output, device=args.device, retries=args.retries,
                   package=args.package, limit=args.limit, resume_mode=args.resume_mode,
                   log_dir=args.log_dir,
                   install_steps=args.install_steps, explore_steps=args.explore_steps,
                   explore_timeout=args.explore_timeout, idle_timeout=args.idle_timeout,
                   credential_store=args.credential_store,
                   google_password_file=args.google_password_file)
    except (OSError, RuntimeError, ValueError) as error:
        LOG.error("Coordinator failed: %s", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
