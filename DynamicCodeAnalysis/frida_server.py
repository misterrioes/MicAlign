"""Check and start the Frida server installed on the Android test device."""

from __future__ import annotations

import re
import subprocess
import time
from runtime_paths import ADB, runtime_env

SERVER = "/data/local/tmp/frida-server"


def _pid(device: str) -> str | None:
    result = subprocess.run(
        [str(ADB), "-s", device, "shell", "pidof", "frida-server"],
        capture_output=True, text=True, timeout=15, env=runtime_env(device),
    )
    if result.returncode == 0 and re.fullmatch(r"\d+(?:\s+\d+)*\s*", result.stdout):
        return result.stdout.strip()
    if result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
        return None
    raise RuntimeError(
        f"Could not check frida-server on {device}: "
        f"{result.stderr.strip() or result.stdout.strip() or f'adb exited {result.returncode}'}"
    )


def ensure_frida_server(device: str) -> str:
    """Return its PID, starting the installed server through su when absent."""
    running = _pid(device)
    if running is not None:
        return running

    started = subprocess.run(
        [str(ADB), "-s", device, "shell", "su", "-c",
         f"{SERVER} >/dev/null 2>&1 &"],
        capture_output=True, text=True, timeout=15, env=runtime_env(device),
    )
    if started.returncode:
        raise RuntimeError(
            f"Could not start frida-server on {device}: "
            f"{started.stderr.strip() or started.stdout.strip() or f'adb exited {started.returncode}'}"
        )
    for _ in range(20):
        running = _pid(device)
        if running is not None:
            return running
        time.sleep(0.25)
    raise RuntimeError(f"frida-server did not start on {device}; check {SERVER} and root access")
