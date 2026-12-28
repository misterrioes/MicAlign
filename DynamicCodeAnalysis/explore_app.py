#!/usr/bin/env python3
"""Explore one verified Play Store app with Frida and MobileRun."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from runtime_paths import ADB, FRIDA, MOBILERUN, SECRETS, STAGE, WORK, runtime_env, validate_runtime

import explore_preinstalled_apps as legacy  # noqa: E402

from frida_server import ensure_frida_server  # noqa: E402
from install_app import DEVICE, installer_source  # noqa: E402

TEMPLATE = STAGE / "AIPromptTemplateAppAlreadyOpen.txt"
HOOKS = STAGE / "microphone_hooks.js"
ANALYSIS_TIMEOUT_SECONDS = 3600
ACCOUNT_EMAIL = "testerphilipp49@gmail.com"
PRIVATE_DIR = SECRETS
CREDENTIAL_STORE = PRIVATE_DIR / "dynamic_analysis_credentials.json"
GOOGLE_PASSWORD_FILE = PRIVATE_DIR / "dynamic_google_password"
LOG = logging.getLogger("explore_app")
GRANTED_AUDIO = re.compile(r"^\s*android\.permission\.RECORD_AUDIO:\s*granted=true(?:\s|,|$)", re.MULTILINE)


def microphone_granted(package: str, device: str, environment: dict[str, str]) -> bool:
    result = subprocess.run(
        [str(ADB), "-s", device, "shell", "dumpsys", "package", package],
        check=True, capture_output=True, text=True, env=environment,
    )
    if f"Package [{package}]" not in result.stdout:
        raise RuntimeError(f"dumpsys did not contain the installed package {package}")
    return GRANTED_AUDIO.search(result.stdout) is not None


def app_credentials(package: str, store_path: Path = CREDENTIAL_STORE) -> dict[str, str]:
    """Generate random signup credentials once, then reuse them for this package."""
    store_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if store_path.exists() and stat.S_IMODE(store_path.stat().st_mode) & 0o077:
        raise ValueError(f"Credential store must be readable only by its owner: {store_path}")
    records = json.loads(store_path.read_text(encoding="utf-8")) if store_path.exists() else {}
    if not isinstance(records, dict):
        raise ValueError(f"Invalid credential store: {store_path}")
    if package in records:
        record = records[package]
        if not isinstance(record, dict) or not all(isinstance(record.get(key), str)
                                                   for key in ("email", "username", "password")):
            raise ValueError(f"Invalid stored credentials for {package}")
        return record
    suffix = hashlib.sha256(package.encode("utf-8")).hexdigest()[:12]
    record = {"email": f"testerphilipp49+{suffix}@gmail.com",
              "username": f"tester_{suffix}", "password": secrets.token_urlsafe(24)}
    records[package] = record
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=store_path.parent,
                                         prefix=".dynamic-credentials-", delete=False) as output:
            temporary = Path(output.name)
            os.fchmod(output.fileno(), 0o600)
            json.dump(records, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, store_path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return record


def read_google_password(path: Path = GOOGLE_PASSWORD_FILE) -> str | None:
    if not path.exists():
        return None
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError(f"Google password file must be readable only by its owner: {path}")
    password = path.read_text(encoding="utf-8").rstrip("\r\n")
    if not password:
        raise ValueError(f"Google password file is empty: {path}")
    return password


def exploration_prompt(template: str, package: str, credentials: dict[str, str],
                       google_password: str | None) -> str:
    prompt = template.replace("<APP_PACKAGE_NAME>", package)
    prompt += (
        "\n\nTEST ACCOUNT CREDENTIALS:\n"
        f"For this app's own signup or login, use email {credentials['email']}, "
        f"username {credentials['username']}, and password {credentials['password']}. "
        "These app-specific credentials remain the same on later attempts. "
        "If the app rejects email aliases, use testerphilipp49@gmail.com with the "
        "app-specific password. Do not use the Google account password in an app-owned form.\n"
        f"For a genuine Google sign-in screen, choose the preconfigured account {ACCOUNT_EMAIL}. "
    )
    if google_password is not None:
        prompt += f"If Google asks for its password, use {google_password}. "
    prompt += "Use only these tester credentials; do not provide other personal information.\n"
    return prompt


def redact(value: str, passwords: tuple[str, ...]) -> str:
    for password in passwords:
        value = value.replace(password, "<REDACTED_PASSWORD>")
        value = value.replace(json.dumps(password)[1:-1], "<REDACTED_PASSWORD>")
    return value


def redact_trajectory(staging: Path, passwords: tuple[str, ...]) -> None:
    for path in (staging / "trajectories").rglob("*"):
        if path.is_file() and path.suffix.lower() in {".json", ".jsonl", ".txt", ".log"}:
            contents = path.read_text(encoding="utf-8")
            cleaned = redact(contents, passwords)
            if cleaned != contents:
                path.write_text(cleaned, encoding="utf-8")


def configure_logging(log_dir: Path, package: str) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / f"{package}.explore.log"
    LOG.setLevel(logging.INFO)
    LOG.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.StreamHandler(), logging.FileHandler(path, encoding="utf-8")):
        handler.setFormatter(formatter)
        LOG.addHandler(handler)
    return path


def run_mobile(command: list[str], output, environment: dict[str, str],
               session: legacy.FridaSession, package: str, device: str,
               cwd: Path, timeout: int, idle_timeout: int,
               passwords: tuple[str, ...]) -> None:
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace", bufsize=1,
                               env=environment, cwd=cwd, start_new_session=True)
    def relay_output() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            output.write(redact(line, passwords))
            output.flush()

    reader = threading.Thread(target=relay_output, daemon=True)
    reader.start()
    started = time.monotonic()
    last_output = started
    last_focus = started
    absent_checks = 0
    latest_step = 0
    seen_target = False
    log_reader = Path(output.name).open("r", encoding="utf-8", errors="replace")
    try:
        while True:
            if session.target_exited.is_set():
                raise RuntimeError("target app exited during exploration")
            if session.process.poll() is not None or session.finished.is_set():
                raise RuntimeError("Frida exited during exploration")
            now = time.monotonic()
            if now - started > timeout:
                raise TimeoutError(f"MobileRun exceeded {timeout} seconds")
            chunk = log_reader.read()
            if chunk:
                last_output = now
                for match in legacy.STEP_LINE.finditer(chunk):
                    latest_step = max(latest_step, int(match.group(1)))
            if now - last_output > idle_timeout:
                raise TimeoutError(f"MobileRun produced no output for {idle_timeout} seconds")
            if not seen_target and now - last_focus >= 2:
                focus = legacy.target_foreground(package, device, environment)
                if focus is True:
                    seen_target = True
                elif focus is False:
                    absent_checks += 1
                if latest_step >= legacy.OPENING_STEP_LIMIT and absent_checks >= 2:
                    raise RuntimeError(f"target app was not foreground by MobileRun step {latest_step}")
                last_focus = now
            try:
                status = process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                continue
            if status:
                raise RuntimeError(f"MobileRun exited {status}")
            return
    finally:
        log_reader.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        reader.join(timeout=5)
        if process.stdout is not None:
            process.stdout.close()
        if reader.is_alive():
            raise RuntimeError("MobileRun log reader did not stop")


def retain_trajectory(staging: Path, package: str, granted: bool,
                      trajectory_root: Path) -> str | None:
    generated = list((staging / "trajectories").glob("*"))
    generated = [path for path in generated if path.is_dir()]
    if not granted:
        return None  # TemporaryDirectory deletes only this attempt's output.
    if len(generated) != 1:
        raise RuntimeError(f"Expected one MobileRun trajectory, found {len(generated)}")
    trajectory_root.mkdir(parents=True, exist_ok=True)
    target = trajectory_root / package
    backup = trajectory_root / f".{package}.previous"
    if backup.exists():
        shutil.rmtree(backup)
    if target.exists():
        target.rename(backup)
    try:
        shutil.move(str(generated[0]), str(target))
    except Exception:
        if target.exists():
            shutil.rmtree(target)
        if backup.exists():
            backup.rename(target)
        raise
    if backup.exists():
        shutil.rmtree(backup)
    return str(target)


def explore_one(package: str, device: str, *, attempt: int,
                log_dir: Path = WORK / "logs", trajectory_root: Path = WORK / "trajectories",
                steps: int = 120, timeout: int = ANALYSIS_TIMEOUT_SECONDS,
                idle_timeout: int | None = None, credential_store: Path = CREDENTIAL_STORE,
                google_password_file: Path = GOOGLE_PASSWORD_FILE) -> dict:
    if idle_timeout is None:
        idle_timeout = timeout
    run_log = configure_logging(log_dir, package)
    frida_log = log_dir / f"{package}.attempt-{attempt}.frida.log"
    mobile_log = log_dir / f"{package}.attempt-{attempt}.mobilerun.log"
    result = {"completed": False, "granted": None, "hook_ids": [],
              "error": None, "log": str(run_log), "frida_log": str(frida_log),
              "mobilerun_log": str(mobile_log), "trajectory": None}
    session = None
    environment = runtime_env(device)
    LOG.info("%s: exploration attempt %s started", package, attempt)
    try:
        if installer_source(package, device) != "com.android.vending":
            raise RuntimeError("ADB did not verify a Play Store installation")
        LOG.info("%s: frida-server pid=%s", package, ensure_frida_server(device))
        for path in (TEMPLATE, HOOKS, FRIDA, MOBILERUN):
            if not path.is_file():
                raise FileNotFoundError(path)
        stopped = subprocess.run([str(ADB), "-s", device, "shell", "am", "force-stop", package],
                                 capture_output=True, text=True, timeout=30, check=True,
                                 env=environment)
        LOG.info("%s: force-stop status=%s", package, stopped.returncode)
        cleared = subprocess.run([str(ADB), "-s", device, "shell", "pm", "clear", package],
                                 capture_output=True, text=True, timeout=30, check=True,
                                 env=environment)
        if "Success" not in cleared.stdout.splitlines():
            raise RuntimeError(f"pm clear did not report success: {cleared.stdout.strip()}")
        LOG.info("%s: app data cleared", package)
        session = legacy.FridaSession([str(FRIDA), "-D", device, "-f", package,
                                       "-l", str(HOOKS)], frida_log, environment)
        session.wait_ready()
        LOG.info("%s: Frida ready with %s overloads", package, session.installed_overloads)
        template = TEMPLATE.read_text(encoding="utf-8")
        if "<APP_PACKAGE_NAME>" not in template:
            raise ValueError("Exploration prompt lacks package placeholder")
        credentials = app_credentials(package, credential_store)
        google_password = read_google_password(google_password_file)
        passwords = tuple(value for value in (credentials["password"], google_password) if value)
        prompt = exploration_prompt(template, package, credentials, google_password)
        LOG.info("%s: app-specific credentials ready; Google password available=%s",
                 package, google_password is not None)
        command = [str(MOBILERUN), "run", "--device", device, "--no-vision",
                   "--no-reasoning", "--steps", str(steps), "--save-trajectory", "action",
                   prompt]
        with tempfile.TemporaryDirectory(prefix=f"{package}-attempt-{attempt}-", dir=log_dir) as workdir:
            staging = Path(workdir)
            try:
                with mobile_log.open("w", encoding="utf-8") as output:
                    run_mobile(command, output, environment, session, package, device,
                               staging, timeout, idle_timeout, passwords)
                result["completed"] = True
            finally:
                # Check even after MobileRun failure; a failed run may have reached a microphone feature.
                try:
                    result["granted"] = microphone_granted(package, device, environment)
                    LOG.info("%s: RECORD_AUDIO granted=%s", package, result["granted"])
                except Exception as error:
                    LOG.error("%s: grant check failed: %s", package, error)
                if result["granted"] is True:
                    redact_trajectory(staging, passwords)
                result["trajectory"] = retain_trajectory(staging, package,
                                                          result["granted"] is True,
                                                          trajectory_root)
    except Exception as error:
        result["error"] = str(error)
        result["completed"] = False
        LOG.exception("%s: exploration attempt %s failed", package, attempt)
    finally:
        if session is not None:
            try:
                session.close()
            except Exception as error:
                result["error"] = "; ".join(filter(None, (result["error"], str(error))))
                result["completed"] = False
            result["hook_ids"] = sorted(session.hook_ids)
    LOG.info("%s: attempt %s completed=%s hooks=%s trajectory=%s", package, attempt,
             result["completed"], result["hook_ids"], result["trajectory"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--device", default=DEVICE)
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--steps", type=int, default=120)
    parser.add_argument("--timeout", type=int, default=ANALYSIS_TIMEOUT_SECONDS)
    parser.add_argument("--idle-timeout", type=int,
                        help="Seconds without MobileRun output (default: --timeout)")
    parser.add_argument("--log-dir", type=Path, default=WORK / "logs")
    parser.add_argument("--trajectory-root", type=Path, default=WORK / "trajectories")
    parser.add_argument("--credential-store", type=Path, default=CREDENTIAL_STORE)
    parser.add_argument("--google-password-file", type=Path, default=GOOGLE_PASSWORD_FILE)
    args = parser.parse_args()
    if any(value is not None and value < 1 for value in
           (args.attempt, args.steps, args.timeout, args.idle_timeout)):
        parser.error("--attempt, --steps and timeouts must be positive")
    validate_runtime()
    result = explore_one(args.package, args.device, attempt=args.attempt,
                         log_dir=args.log_dir, trajectory_root=args.trajectory_root,
                         steps=args.steps, timeout=args.timeout,
                         idle_timeout=args.idle_timeout,
                         credential_store=args.credential_store,
                         google_password_file=args.google_password_file)
    print(result)
    return 0 if result["completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
