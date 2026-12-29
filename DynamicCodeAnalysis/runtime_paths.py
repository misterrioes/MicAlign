"""Runtime paths for the movable MicAlign dynamic stage."""

from __future__ import annotations

import os
from pathlib import Path

STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parent
WORK = (Path(os.environ["MICALIGN_RUN_ROOT"]).resolve() / "dynamic_work"
        if os.environ.get("MICALIGN_RUN_ROOT") else STAGE / "work")
SECRETS = ROOT / "Secrets"
ADB = STAGE / "tools" / "adb"
FRIDA = ROOT / ".frida-venv" / "bin" / "frida"
MOBILERUN = ROOT / ".venv" / "bin" / "mobilerun"
MOBILERUN_CONFIG = SECRETS / "mobilerun_config.yaml"
ADB_KEY = SECRETS / "adbkey"
ADB_PUBLIC_KEY = SECRETS / "adbkey.pub"


def runtime_env(device: str | None = None) -> dict[str, str]:
    """Keep the tools' config, keys, cache, and executable lookup in MicAlign."""
    environment = os.environ.copy()
    for name in ("config", "cache", "data"):
        (WORK / "xdg" / name).mkdir(parents=True, exist_ok=True)
    environment.update(
        MOBILERUN_CONFIG=str(MOBILERUN_CONFIG),
        ADB_VENDOR_KEYS=str(ADB_KEY),
        XDG_CONFIG_HOME=str(WORK / "xdg" / "config"),
        XDG_CACHE_HOME=str(WORK / "xdg" / "cache"),
        XDG_DATA_HOME=str(WORK / "xdg" / "data"),
        PATH=os.pathsep.join((str(ADB.parent), str(FRIDA.parent),
                              str(MOBILERUN.parent), environment.get("PATH", ""))),
    )
    if device is not None:
        environment["ANDROID_SERIAL"] = device
    return environment


def validate_runtime() -> None:
    """Fail before changing device state when a local prerequisite is absent."""
    required = (ADB, FRIDA, MOBILERUN, MOBILERUN_CONFIG, ADB_KEY, ADB_PUBLIC_KEY,
                STAGE / "microphone_hooks.js", STAGE / "AIPromptTemplateAppAlreadyOpen.txt")
    for path in required:
        if not path.is_file():
            raise FileNotFoundError(f"Dynamic prerequisite missing: {path}")
    for path in (ADB, FRIDA, MOBILERUN):
        if not os.access(path, os.X_OK):
            raise PermissionError(f"Dynamic tool is not executable: {path}")


def local_ref(value: str | Path | None) -> str | None:
    """Use movable references for paths inside MicAlign; preserve external overrides."""
    if value is None:
        return None
    path = Path(value)
    if not path.is_absolute():
        return str(path)
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def resolve_ref(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path
