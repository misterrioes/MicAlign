"""Explore installed Android apps under Frida and annotate a copy of a JSONL file.

Example:
    python explore_preinstalled_apps.py testFrida.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from runtime_paths import ADB, FRIDA, MOBILERUN, WORK, runtime_env, validate_runtime

if __package__:
    from .frida_server import ensure_frida_server
else:
    from frida_server import ensure_frida_server

DEFAULT_DEVICE = "9A251FFAZ00CZ6"
PACKAGE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
GRANTED_AUDIO = re.compile(r"^\s*android\.permission\.RECORD_AUDIO:\s*granted=true(?:\s|,|$)", re.MULTILINE)


def load_jsonl(path: Path) -> tuple[list[str], dict[str, list[int]]]:
    lines = path.read_text(encoding="utf-8-sig").splitlines(keepends=True)
    package_lines: dict[str, list[int]] = {}
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSONL on line {index + 1}: {error}") from error
        if not isinstance(row, dict):
            raise ValueError(f"Expected an object on JSONL line {index + 1}")
        package = row.get("pkg")
        if isinstance(package, str):
            package_lines.setdefault(package, []).append(index)
    return lines, package_lines


SCRIPT_DIR = Path(__file__).resolve().parent
TEMPLATE = SCRIPT_DIR / "AIPromptTemplateAppAlreadyOpen.txt"
HOOKS = SCRIPT_DIR / "microphone_hooks.js"
LOG_DIR = WORK / "ExplorationLogs"
HOOK_PREFIX = "[microphone-hook] "
READY_TIMEOUT_SECONDS = 45
ATTEMPTS = 3
OPENING_STEP_LIMIT = 20
FOREGROUND_CHECK_SECONDS = 2
STEP_LINE = re.compile(r"Step\s+(\d+)/\d+")


class TargetExited(RuntimeError):
    """The app process exited, so further UI exploration cannot make progress."""


class TargetUnavailable(TargetExited):
    """The target app never became usable during the opening step budget."""


def note(path: Path, message: str) -> None:
    timestamp = datetime.now(timezone.utc).isoformat()
    with path.open("a", encoding="utf-8") as output:
        output.write(f"\n[runner {timestamp}] {message}\n")


def error_text(error: Exception) -> str:
    if isinstance(error, subprocess.CalledProcessError):
        detail = (error.stderr or error.stdout or "").strip()
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        return f"{Path(str(error.cmd[0])).name} exited with status {error.returncode}" + (
            f": {detail[-1000:]}" if detail else ""
        )
    return str(error)


def installed(package: str, device: str, environment: dict[str, str]) -> bool:
    result = subprocess.run(
        [str(ADB), "-s", device, "shell", "pm", "path", package],
        check=True, capture_output=True, text=True, env=environment,
    )
    return any(line.startswith("package:") for line in result.stdout.splitlines())


def microphone_granted(package: str, device: str, environment: dict[str, str]) -> bool:
    result = subprocess.run(
        [str(ADB), "-s", device, "shell", "dumpsys", "package", package],
        check=True, capture_output=True, text=True, env=environment,
    )
    if f"Package [{package}]" not in result.stdout:
        raise RuntimeError(f"dumpsys did not contain the installed package {package}")
    return GRANTED_AUDIO.search(result.stdout) is not None


def target_foreground(package: str, device: str,
                      environment: dict[str, str]) -> bool | None:
    """Return None if Android does not report a focused window."""
    try:
        state = subprocess.run(
            [str(ADB), "-s", device, "shell", "dumpsys", "window"],
            check=True, capture_output=True, text=True, env=environment,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    for line in state.splitlines():
        if "mCurrentFocus=" in line:
            return f"{package}/" in line or f" {package} " in line
    return None


class FridaSession:
    """Drain Frida's output continuously, even while MobileRun is blocking."""

    def __init__(self, command: list[str], log_path: Path, environment: dict[str, str]):
        self.log = log_path.open("w", encoding="utf-8")
        try:
            self.process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, bufsize=1, env=environment,
            )
        except Exception:
            self.log.close()
            raise
        self.ready = threading.Event()
        self.finished = threading.Event()
        self.target_exited = threading.Event()
        self.installed_overloads = 0
        self.hook_ids: set[str] = set()
        self.last_error: str | None = None
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        try:
            assert self.process.stdout is not None
            for line in self.process.stdout:
                self.log.write(line)
                self.log.flush()
                if any(marker in line for marker in
                       ("Failed to spawn:", "Failed to attach:", "Error:",
                        "unable to connect", "Permission denied")):
                    self.last_error = line.strip()
                if "Process terminated" in line or "Process crashed" in line:
                    self.target_exited.set()
                if HOOK_PREFIX not in line:
                    continue
                payload = line.split(HOOK_PREFIX, 1)[1]
                try:
                    event, _ = json.JSONDecoder().raw_decode(payload.lstrip())
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                if event.get("event") == "ready":
                    self.installed_overloads = event.get("installedOverloads", 0)
                    self.ready.set()
                elif event.get("outcome") in {"returned", "threw"}:
                    hook_id = event.get("id")
                    if isinstance(hook_id, str):
                        self.hook_ids.add(hook_id)
        finally:
            self.finished.set()

    def wait_ready(self) -> None:
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        while not self.ready.is_set():
            if self.target_exited.is_set():
                raise TargetExited("target app exited before the hooks became ready")
            if self.finished.is_set() or self.process.poll() is not None:
                self.reader.join(timeout=1)
                detail = f": {self.last_error}" if self.last_error else ""
                raise RuntimeError(f"Frida exited before the hooks became ready{detail}")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"Frida hooks were not ready within {READY_TIMEOUT_SECONDS} seconds")
            self.ready.wait(min(remaining, 0.1))
        if self.installed_overloads <= 0:
            raise RuntimeError("Frida reported ready but installed no hook overloads")
        if self.target_exited.is_set():
            raise TargetExited("target app exited immediately after Frida launch")
        if self.process.poll() is not None:
            raise RuntimeError("Frida exited immediately after installing hooks")

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.process.stdin is not None:
            self.process.stdin.close()
        self.reader.join(timeout=5)
        if self.reader.is_alive():
            raise RuntimeError("Frida output reader did not stop")
        if self.process.stdout is not None:
            self.process.stdout.close()
        self.log.close()


@dataclass
class AttemptResult:
    granted: bool | None = None
    hook_ids: set[str] = field(default_factory=set)
    error: str | None = None
    terminal_status: str | None = None


def run_mobilerun(command: list[str], output, environment: dict[str, str],
                  session: FridaSession, package: str, device: str) -> None:
    """Stop MobileRun promptly if Frida reports that the target app exited."""
    if session.target_exited.is_set():
        raise TargetExited("target app exited before MobileRun started")
    log_reader = None
    if hasattr(output, "name") and isinstance(output.name, str):
        log_reader = open(output.name, "r", encoding="utf-8", errors="replace")
        log_reader.seek(output.tell())
    try:
        process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                   env=environment, start_new_session=True)
    except Exception:
        if log_reader is not None:
            log_reader.close()
        raise
    latest_step = 0
    step_buffer = ""
    negative_focus_checks = 0
    seen_target = False
    last_focus_check = time.monotonic()
    try:
        while True:
            if session.target_exited.is_set():
                raise TargetExited("target app exited during MobileRun exploration")
            if session.process.poll() is not None or session.finished.is_set():
                raise RuntimeError("Frida exited during MobileRun exploration")
            if log_reader is not None and not seen_target:
                step_buffer = (step_buffer + log_reader.read())[-1000:]
                for match in STEP_LINE.finditer(step_buffer):
                    latest_step = max(latest_step, int(match.group(1)))
                now = time.monotonic()
                if now - last_focus_check >= FOREGROUND_CHECK_SECONDS:
                    focus = target_foreground(package, device, environment)
                    if focus is True:
                        seen_target = True
                    elif focus is False:
                        negative_focus_checks += 1
                    last_focus_check = now
                if latest_step >= OPENING_STEP_LIMIT and negative_focus_checks >= 2:
                    raise TargetUnavailable(
                        f"target app was not foreground by MobileRun step {latest_step}"
                    )
            try:
                status = process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                continue
            if status:
                raise subprocess.CalledProcessError(status, command)
            return
    finally:
        if log_reader is not None:
            log_reader.close()
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)


def run_attempt(package: str, attempt: int, *, device: str, template: str,
                frida: Path, hooks: Path, mobilerun: Path,
                log_path: Path, mobilerun_log: Path,
                environment: dict[str, str]) -> AttemptResult:
    result = AttemptResult()
    session: FridaSession | None = None
    explored = False
    note(log_path, f"{package}: attempt {attempt}/{ATTEMPTS} started")
    try:
        subprocess.run([str(ADB), "-s", device, "shell", "am", "force-stop", package],
                       check=True, env=environment)
        cleared = subprocess.run(
            [str(ADB), "-s", device, "shell", "pm", "clear", package],
            check=True, capture_output=True, text=True, env=environment,
        )
        if "Success" not in cleared.stdout.splitlines():
            raise RuntimeError(f"pm clear did not report success for {package}: {cleared.stdout.strip()}")

        session = FridaSession(
            [str(frida), "-D", device, "-f", package, "-l", str(hooks)],
            log_path, environment,
        )
        session.wait_ready()
        prompt = template.replace("<APP_PACKAGE_NAME>", package)
        command = [str(mobilerun), "run", "--device", device, "--no-vision",
                   "--no-reasoning", "--steps", "120", prompt]
        note(mobilerun_log, f"{package}: attempt {attempt}/{ATTEMPTS} started")
        explored = True
        try:
            with mobilerun_log.open("a", encoding="utf-8") as output:
                run_mobilerun(command, output, environment, session, package, device)
        finally:
            # A failed MobileRun attempt can still have requested the permission.
            result.granted = microphone_granted(package, device, environment)
        if session.target_exited.is_set():
            raise TargetExited("target app exited during MobileRun exploration")
        if session.process.poll() is not None or session.finished.is_set():
            raise RuntimeError("Frida exited during MobileRun exploration")
    except TargetExited as error:
        result.error = error_text(error)
        result.terminal_status = (
            "could_not_open" if isinstance(error, TargetUnavailable) else "app_exited"
        )
    except (OSError, RuntimeError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        result.error = error_text(error)
    finally:
        if session is not None:
            try:
                session.close()
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                result.error = "; ".join(filter(None, (result.error, error_text(error))))
            result.hook_ids.update(session.hook_ids)
        if explored and result.granted is None and result.error is None:
            result.error = "microphone grant could not be checked"
        note(log_path, f"{package}: attempt {attempt}/{ATTEMPTS} " +
             (f"failed: {result.error}" if result.error else "completed"))
    return result


def write_results(path: Path, lines: list[str], indexes: list[int], values: dict) -> None:
    updated = lines.copy()
    for index in indexes:
        row = json.loads(updated[index])
        row.update(values)
        updated[index] = json.dumps(row, ensure_ascii=False) + "\n"
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.writelines(updated)
            temporary.flush()
            os.fsync(temporary.fileno())
        temporary_path.chmod(stat.S_IMODE(path.stat().st_mode))
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    lines[:] = updated


def run_batch(jsonl: Path, *, output: Path | None = None, device: str = DEFAULT_DEVICE,
              template_path: Path = TEMPLATE, hooks: Path = HOOKS,
              frida: Path = FRIDA, mobilerun: Path = MOBILERUN,
              log_dir: Path = LOG_DIR) -> int:
    output = output or jsonl.with_name(f"{jsonl.stem}_explored.jsonl")
    if output.resolve() == jsonl.resolve():
        raise ValueError("Output must differ from the input JSONL")
    for path in (template_path, hooks, frida, mobilerun):
        if not path.is_file():
            raise ValueError(f"Required file does not exist: {path}")
    template = template_path.read_text(encoding="utf-8")
    if "<APP_PACKAGE_NAME>" not in template:
        raise ValueError(f"Prompt template has no <APP_PACKAGE_NAME> placeholder: {template_path}")
    lines, _ = load_jsonl(jsonl)
    output.write_text("".join(lines), encoding="utf-8")
    log_dir.mkdir(parents=True, exist_ok=True)
    environment = runtime_env(device)
    package_lines: dict[str | None, list[int]] = {}
    for index, line in enumerate(lines):
        if line.strip():
            package = json.loads(line).get("pkg")
            package_lines.setdefault(package if isinstance(package, str) else None, []).append(index)

    failures = 0
    for package, indexes in package_lines.items():
        values = {
            "dynamicRequestedPermission": None,
            "dynamicHookTriggered": None,
            "dynamicHookIds": [],
            "dynamicExplorationStatus": "failed",
            "dynamicExplorationError": None,
        }
        if not isinstance(package, str) or not PACKAGE.fullmatch(package):
            values.update(dynamicExplorationStatus="invalid_package",
                          dynamicExplorationError=f"Invalid package name: {package!r}")
        else:
            try:
                exists = installed(package, device, environment)
                if exists:
                    ensure_frida_server(device)
            except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
                values["dynamicExplorationError"] = error_text(error)
            else:
                if not exists:
                    values.update(dynamicExplorationStatus="not_installed",
                                  dynamicExplorationError=f"Package {package} is not installed")
                else:
                    log_path = log_dir / f"{package}.log"
                    mobilerun_log = log_dir / f"{package}.mobilerun.log"
                    all_ids: set[str] = set()
                    last_error: str | None = None
                    for attempt in range(1, ATTEMPTS + 1):
                        print(f"{package}: attempt {attempt}/{ATTEMPTS}", flush=True)
                        attempt_result = run_attempt(
                            package, attempt, device=device, template=template,
                            frida=frida, hooks=hooks, mobilerun=mobilerun,
                            log_path=log_path, mobilerun_log=mobilerun_log,
                            environment=environment,
                        )
                        all_ids.update(attempt_result.hook_ids)
                        if attempt_result.granted is not None:
                            values["dynamicRequestedPermission"] = (
                                values["dynamicRequestedPermission"] is True
                                or attempt_result.granted
                            )
                        if attempt_result.error is None:
                            values["dynamicExplorationStatus"] = "completed"
                            values["dynamicHookTriggered"] = bool(all_ids)
                            last_error = None
                            break
                        last_error = attempt_result.error
                        print(f"{package}: attempt {attempt}/{ATTEMPTS} failed: {last_error}",
                              file=sys.stderr, flush=True)
                        if attempt_result.terminal_status is not None:
                            values["dynamicExplorationStatus"] = attempt_result.terminal_status
                            break
                    values["dynamicHookIds"] = sorted(all_ids)
                    if last_error is not None:
                        values["dynamicExplorationError"] = last_error
                        values["dynamicHookTriggered"] = True if all_ids else None
        if values["dynamicExplorationStatus"] != "completed":
            failures += 1
            print(f"{package!r}: {values['dynamicExplorationStatus']}: "
                  f"{values['dynamicExplorationError']}", file=sys.stderr, flush=True)
        write_results(output, lines, indexes, values)
    print(f"Results written to {output}", flush=True)
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path, help="Input JSONL with pkg fields")
    parser.add_argument("--output", type=Path, help="Output JSONL (default: <input-stem>_explored.jsonl)")
    parser.add_argument("--device", default=os.environ.get("ANDROID_SERIAL", DEFAULT_DEVICE),
                        help="ADB/Frida device serial")
    args = parser.parse_args(argv)
    try:
        validate_runtime()
        return run_batch(args.jsonl, output=args.output, device=args.device)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
