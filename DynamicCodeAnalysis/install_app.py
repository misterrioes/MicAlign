#!/usr/bin/env python3
"""Install one JSONL app through Google Play and verify its installer with ADB."""

from __future__ import annotations

import argparse
import base64
import binascii
import logging
import os
import re
import signal
import subprocess
import time
from pathlib import Path
from runtime_paths import ADB, MOBILERUN, WORK, runtime_env, validate_runtime

DEVICE = os.environ.get("ANDROID_SERIAL", "9A251FFAZ00CZ6")
PACKAGE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
LOG = logging.getLogger("install_app")


def configure_logging(log_dir: Path, package: str) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / f"{package}.install.log"
    LOG.setLevel(logging.INFO)
    LOG.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.StreamHandler(), logging.FileHandler(path, encoding="utf-8")):
        handler.setFormatter(formatter)
        LOG.addHandler(handler)
    return path


def decoded_label(row: dict) -> str:
    try:
        label = base64.b64decode(row["label"], validate=True).decode("utf-8").strip()
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, binascii.Error) as error:
        raise ValueError(f"Invalid base64 label for {row.get('pkg')}") from error
    if not label:
        raise ValueError(f"Empty label for {row.get('pkg')}")
    return label


def adb(device: str, *args: str) -> str:
    result = subprocess.run([str(ADB), "-s", device, *args], capture_output=True,
                            text=True, timeout=30, env=runtime_env(device))
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or
                           f"adb {' '.join(args)} exited {result.returncode}")
    return result.stdout


def installer_source(package: str, device: str) -> str | None:
    """Return the exact package's installer; None means the package is absent."""
    for line in adb(device, "shell", "pm", "list", "packages", "-i", package).splitlines():
        match = re.fullmatch(r"package:(\S+)\s+installer=(\S+)", line.strip())
        if match and match.group(1) == package:
            return match.group(2)
    return None


def install_one(package: str, label: str, device: str, *, steps: int = 80,
                mobilerun: Path = MOBILERUN, log_dir: Path = WORK / "logs") -> dict:
    log_path = configure_logging(log_dir, package)
    result = {"verified": False, "error": None, "log": str(log_path)}
    try:
        if not PACKAGE.fullmatch(package):
            raise ValueError(f"Invalid package ID: {package!r}")
        source = installer_source(package, device)
        LOG.info("%s: current installer=%s", package, source)
        if source == "com.android.vending":
            result["verified"] = True
            return result
        if source is not None:
            LOG.info("%s: removing non-Play installation", package)
            output = adb(device, "shell", "pm", "uninstall", package)
            if "Success" not in output.splitlines():
                raise RuntimeError(f"Uninstall did not report success: {output.strip()}")
        if installer_source("com.android.vending", device) is None:
            raise RuntimeError("Google Play Store is absent")
        if not mobilerun.is_file():
            raise FileNotFoundError(mobilerun)
        listing = f"market://details?id={package}"
        adb(device, "shell", "am", "start", "-a", "android.intent.action.VIEW",
            "-d", listing, "-p", "com.android.vending")
        prompt = (
            f"The exact Google Play listing for package {package} ({label}) is open. "
            "If an Install button is visible, tap it and wait until installation finishes. "
            "When scrolling, use fast, long swipe gestures. "
            "Handle ordinary Play Store prompts. Do not select any other listing, make a purchase, "
            "or open the installed app. If this listing is unavailable, report it and stop."
        )
        command = [str(mobilerun), "run", "--device", device,
                   "--steps", str(steps), prompt]
        LOG.info("%s: opened exact Play Store listing; starting MobileRun", package)
        environment = runtime_env(device)
        with log_path.open("a", encoding="utf-8") as output:
            process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                       env=environment, start_new_session=True)
            try:
                status = process.wait(timeout=360)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                status = None
        source = None
        for check in range(11):
            source = installer_source(package, device)
            if source == "com.android.vending":
                break
            if check < 10:
                time.sleep(2)
        result["verified"] = source == "com.android.vending"
        if not result["verified"]:
            raise RuntimeError(f"Play Store install unverified (MobileRun status={status}, installer={source})")
        LOG.info("%s: verified Play Store installation (MobileRun status=%s)", package, status)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        result["error"] = str(error)
        LOG.exception("%s: installation attempt failed", package)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("--label", required=True, help="Plain-text Play Store app title")
    parser.add_argument("--device", default=DEVICE)
    parser.add_argument("--steps", type=int, default=80)
    parser.add_argument("--mobilerun", type=Path, default=MOBILERUN)
    parser.add_argument("--log-dir", type=Path, default=WORK / "logs")
    args = parser.parse_args()
    if args.steps < 1:
        parser.error("--steps must be positive")
    validate_runtime()
    result = install_one(args.package, args.label, args.device, steps=args.steps,
                         mobilerun=args.mobilerun, log_dir=args.log_dir)
    print(result)
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
