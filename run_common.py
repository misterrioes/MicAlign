"""Paths and stage handoffs for the MicAlign pipeline."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
RUN_ROOT = Path(os.environ["MICALIGN_RUN_ROOT"]).resolve() if os.environ.get("MICALIGN_RUN_ROOT") else None
DATA = RUN_ROOT / "data" if RUN_ROOT else ROOT / "data"
MANIFEST = DATA / "run_manifest.json"
SECRETS = ROOT / "Secrets"
FILTERED_METADATA = ROOT / "PreFiltering" / "metadata-2024-12-12_filtered.jsonl"
ORDER = ("sampling", "expectation", "declaration", "observation", "dynamic")


def slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").lower()


def stage_output(source: Path, suffix: str, override: Path | None) -> Path:
    return override.resolve() if override is not None else DATA / f"{source.stem}_{suffix}.jsonl"


def manifest_ref(path: Path) -> str:
    """Store local paths relative to MicAlign so the folder can be moved."""
    absolute = path.resolve()
    try:
        return absolute.relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return str(absolute)


def resolve_manifest_ref(value: str) -> Path:
    path = Path(value)
    return (path if path.is_absolute() else ROOT / path).resolve()


def _read_manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {}


def _write_manifest(state: dict) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=DATA, delete=False) as target:
        temporary = Path(target.name)
        json.dump(state, target, indent=2)
        target.write("\n")
    os.replace(temporary, MANIFEST)


def stage_input(stage: str, override: Path | None) -> Path:
    """Use an explicit input, the local sampling frame, or the prior stage result."""
    if stage not in ORDER:
        raise ValueError(f"Unknown stage: {stage}")
    if override is not None:
        return override.resolve()
    if stage == "sampling":
        return FILTERED_METADATA
    manifest = _read_manifest()
    prior = ORDER[ORDER.index(stage) - 1]
    value = manifest.get(prior)
    if not value:
        raise ValueError(f"No {prior} result recorded in {MANIFEST}; run that stage first or pass --input")
    path = resolve_manifest_ref(value)
    if not path.is_file():
        raise FileNotFoundError(path)
    return path


def record_stage(stage: str, path: Path) -> None:
    """Record a completed stage and invalidate outputs that depend on it."""
    if stage not in ORDER:
        raise ValueError(f"Unknown stage: {stage}")
    state = _read_manifest()
    state[stage] = manifest_ref(path)
    for downstream in ORDER[ORDER.index(stage) + 1:]:
        state.pop(downstream, None)
    if stage == "sampling":
        state.pop("expectation_models", None)
        state.pop("expectation_input", None)
        state.pop("expectation_source_sha256", None)
        state.pop("expectation_active_models", None)
    if stage in ("sampling", "expectation", "declaration"):
        state.pop("observation_batch", None)
    state.pop("declaration_with_value", None)
    _write_manifest(state)


def record_model(model: str, path: Path, source: Path, source_sha256: str) -> None:
    """Record one complete model file and invalidate a previous consensus."""
    state = _read_manifest()
    source_path = manifest_ref(source)
    if (state.get("expectation_input") != source_path
            or state.get("expectation_source_sha256") != source_sha256):
        state["expectation_models"] = {}
    state["expectation_input"] = source_path
    state["expectation_source_sha256"] = source_sha256
    state.setdefault("expectation_models", {})[model] = manifest_ref(path)
    for downstream in ORDER[1:]:
        state.pop(downstream, None)
    state.pop("expectation_active_models", None)
    state.pop("observation_batch", None)
    state.pop("declaration_with_value", None)
    _write_manifest(state)


def record_expectation(path: Path, models: list[str]) -> None:
    """Record the final consensus and its ordered model selection."""
    state = _read_manifest()
    state["expectation"] = manifest_ref(path)
    state["expectation_active_models"] = list(models)
    for downstream in ORDER[2:]:
        state.pop(downstream, None)
    state.pop("observation_batch", None)
    state.pop("declaration_with_value", None)
    _write_manifest(state)


def load_gateway_token() -> str:
    """Read the token from the environment or MicAlign's private Secrets folder."""
    for name in ("OLLAMA_REMOTE_TOKEN_NO_BEAR", "OLLAMA_REMOTE_TOKEN"):
        token = (os.environ.get(name) or "").removeprefix("Bearer ").strip()
        if token:
            return token
    secret_file = SECRETS / "ollama.env"
    if secret_file.is_file():
        for line in secret_file.read_text(encoding="utf-8").splitlines():
            match = re.match(r"\s*(?:export\s+)?(?:OLLAMA_REMOTE_TOKEN_NO_BEAR|OLLAMA_REMOTE_TOKEN)=(.*)\s*$", line)
            if match:
                token = match.group(1).strip().strip("\"'").removeprefix("Bearer ").strip()
                if token:
                    return token
    raise ValueError(f"Gateway token missing from environment and {secret_file}")


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8-sig") as source:
        for number, line in enumerate(source, 1):
            if line.strip():
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get("pkg"), str):
                    raise ValueError(f"Invalid app row at {path}:{number}")
                rows.append(row)
    if len({row["pkg"] for row in rows}) != len(rows):
        raise ValueError(f"Duplicate packages in {path}")
    return rows


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as target:
        temporary = Path(target.name)
        for row in rows:
            target.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
    os.replace(temporary, path)
