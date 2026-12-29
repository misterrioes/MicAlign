#!/usr/bin/env python3
"""Validate and run MicAlign from Sampling through DynamicCodeAnalysis."""

from __future__ import annotations

import argparse
import base64
import binascii
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

from run_common import ROOT, load_gateway_token, manifest_ref
from Sampling.sample_jsonl import sample_jsonl

STAGES = ("sampling", "expectation", "declaration", "observation", "dynamic")
SMOKE_EXPLORE_STEPS = 10
DEFAULT_CONFIG = ROOT / "orchestrator_config.json"
RUNS = ROOT / "data/orchestrator_runs"
PACKAGE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
CONFIG_KEYS = {
    "sampling": {"size", "seed", "output"},
    "expectation": {"models", "temperature", "seeds", "output", "api_url", "retries",
                    "retry_failed", "timeout", "workers", "log_file"},
    "declaration": {"output", "model", "retry_model", "api_timeout", "chunk_size",
                    "stream", "retry_failed", "force_crawl",
                    "no_browser", "processes", "validation_retries", "validation_temperature"},
    "observation": {"output", "batch_output", "processes", "retry_all", "local_only",
                    "split_apks", "worker_timeout", "apk_directory", "functions", "apkeep",
                    "apkeep_ini"},
    "dynamic": {"output", "device", "retries", "explore_steps", "resume_mode"},
}
PATH_KEYS = {
    "sampling": {"output"},
    "expectation": {"output", "log_file"},
    "declaration": {"output"},
    "observation": {"output", "batch_output", "apk_directory", "functions", "apkeep", "apkeep_ini"},
    "dynamic": {"output"},
}
BOOL_KEYS = {
    "sampling": set(),
    "expectation": {"retry_failed"},
    "declaration": {"stream", "retry_failed", "force_crawl", "no_browser"},
    "observation": {"retry_all", "local_only", "split_apks"},
    "dynamic": set(),
}
OPTION_NAMES = {
    "api_url": "api-url", "retry_failed": "retry-failed", "log_file": "log-file",
    "retry_model": "retry-model", "api_timeout": "api-timeout", "chunk_size": "chunk-size",
    "force_crawl": "force-crawl",
    "no_browser": "no-browser", "validation_retries": "validation-retries",
    "validation_temperature": "validation-temperature", "batch_output": "batch-output",
    "retry_all": "retry-all", "local_only": "local-only", "split_apks": "split-apks",
    "worker_timeout": "worker-timeout", "apk_directory": "apk-directory",
    "apkeep_ini": "apkeep-ini", "resume_mode": "resume-mode",
    "explore_steps": "explore-steps",
}
REQUIRED_FIELDS = {
    "expectation": "expectation_value",
    "declaration": "declaration_value",
    "observation": "observation_status",
    "dynamic": "dynamicRunStatus",
}


class OrchestratorError(ValueError):
    """A run cannot safely continue."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def require_int(value: object, name: str, minimum: int | None = None) -> None:
    if type(value) is not int or (minimum is not None and value < minimum):
        raise OrchestratorError(f"{name} must be an integer" +
                                (f" >= {minimum}" if minimum is not None else ""))


def require_number(value: object, name: str, minimum: float = 0, *, positive: bool = False,
                   maximum: float | None = None) -> None:
    if (type(value) not in (int, float) or not math.isfinite(value) or
            (value <= minimum if positive else value < minimum) or
            (maximum is not None and value > maximum)):
        raise OrchestratorError(f"{name} is outside its permitted finite range")


def validate_config(raw: object, base: Path) -> dict:
    if not isinstance(raw, dict) or set(raw) != set(STAGES):
        raise OrchestratorError(f"Config must contain exactly these sections: {', '.join(STAGES)}")
    config = {}
    for stage in STAGES:
        section = raw[stage]
        if not isinstance(section, dict) or set(section) != CONFIG_KEYS[stage]:
            raise OrchestratorError(f"{stage} config keys must match the bundled config")
        config[stage] = dict(section)
        for key in BOOL_KEYS[stage]:
            if type(section[key]) is not bool:
                raise OrchestratorError(f"{stage}.{key} must be boolean")
        for key in PATH_KEYS[stage]:
            value = section[key]
            if value is not None:
                if not isinstance(value, str) or not value.strip() or "://" in value:
                    raise OrchestratorError(f"{stage}.{key} must be a local path or null")
                path = Path(value)
                config[stage][key] = str((path if path.is_absolute() else base / path).resolve())
    s, e, d, o, y = (config[stage] for stage in STAGES)
    require_int(s["size"], "sampling.size", 1)
    require_int(s["seed"], "sampling.seed")
    if not isinstance(e["models"], list) or not e["models"] or any(
        not isinstance(model, str) or not model.strip() for model in e["models"]
    ):
        raise OrchestratorError("expectation.models must be a nonempty list of model names")
    from Expectation.run import build_model_runs
    require_number(e["temperature"], "expectation.temperature")
    if e["seeds"] is not None:
        if not isinstance(e["seeds"], list):
            raise OrchestratorError("expectation.seeds must be a list or null")
        for seed in e["seeds"]:
            require_int(seed, "expectation.seeds entry")
    try:
        build_model_runs(e["models"], e["temperature"], e["seeds"])
    except ValueError as error:
        raise OrchestratorError(f"expectation model settings: {error}") from error
    if e["log_file"] and len(e["models"]) != 1:
        raise OrchestratorError("expectation.log_file requires one model run")
    for key, floor in (("retries", 0), ("workers", 1)):
        require_int(e[key], f"expectation.{key}", floor)
    require_number(e["timeout"], "expectation.timeout", positive=True)
    url = urlparse(e["api_url"]) if isinstance(e["api_url"], str) else None
    if not url or url.scheme not in ("http", "https") or not url.netloc:
        raise OrchestratorError("expectation.api_url must be an HTTP(S) URL")
    if not isinstance(d["model"], str) or not d["model"].strip():
        raise OrchestratorError("declaration.model must be nonempty")
    if d["retry_model"] is not None and (not isinstance(d["retry_model"], str) or
                                         not d["retry_model"].strip() or
                                         d["retry_model"] == d["model"]):
        raise OrchestratorError("declaration.retry_model must differ from model")
    for key, floor in (("chunk_size", 1), ("processes", 1), ("validation_retries", 0)):
        require_int(d[key], f"declaration.{key}", floor)
    require_number(d["api_timeout"], "declaration.api_timeout", positive=True)
    require_number(d["validation_temperature"], "declaration.validation_temperature", maximum=2)
    require_int(o["processes"], "observation.processes", 1)
    require_number(o["worker_timeout"], "observation.worker_timeout", positive=True)
    for key in ("apk_directory", "functions", "apkeep", "apkeep_ini"):
        if o[key] is None:
            raise OrchestratorError(f"observation.{key} must be a local path")
    if not isinstance(y["device"], str) or not y["device"].strip():
        raise OrchestratorError("dynamic.device must be nonempty")
    require_int(y["retries"], "dynamic.retries", 0)
    require_int(y["explore_steps"], "dynamic.explore_steps", 1)
    if y["resume_mode"] not in ("untouched", "include-failed", "retry-transient"):
        raise OrchestratorError("dynamic.resume_mode is invalid")
    configured_outputs = [value for stage in STAGES for key, value in config[stage].items()
                          if key in ("output", "batch_output") and value is not None]
    if len(set(configured_outputs)) != len(configured_outputs):
        raise OrchestratorError("Configured stage outputs must be distinct")
    return config


def load_config(path: Path) -> dict:
    if not path.is_file():
        raise OrchestratorError(f"Config file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise OrchestratorError(f"Invalid config file {path}: {error}") from error
    return validate_config(raw, path.parent)


def validate_input(path: Path) -> tuple[list[str], dict, list[dict]]:
    if path.suffix.lower() != ".jsonl" or not path.is_file():
        raise OrchestratorError(f"--input must be an existing local .jsonl file: {path}")
    packages, first, pair = [], None, []
    seen = set()
    try:
        with path.open(encoding="utf-8-sig") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    raise OrchestratorError(f"{path}:{number}: blank JSONL line")
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as error:
                    raise OrchestratorError(f"{path}:{number}: invalid JSON: {error}") from error
                if not isinstance(row, dict):
                    raise OrchestratorError(f"{path}:{number}: expected a JSON object")
                pkg = row.get("pkg")
                if not isinstance(pkg, str) or not PACKAGE.fullmatch(pkg) or pkg in seen:
                    raise OrchestratorError(f"{path}:{number}: invalid or duplicate pkg: {pkg!r}")
                label = row.get("label")
                try:
                    decoded = base64.b64decode(label, validate=True).decode("utf-8").strip()
                except (TypeError, ValueError, UnicodeError, binascii.Error) as error:
                    raise OrchestratorError(f"{path}:{number}: invalid base64 label") from error
                if not decoded:
                    raise OrchestratorError(f"{path}:{number}: empty label")
                seen.add(pkg)
                packages.append(pkg)
                if first is None:
                    first = row
                if len(pair) < 2:
                    pair.append(row)
    except UnicodeError as error:
        raise OrchestratorError(f"{path}: input must be UTF-8") from error
    if first is None:
        raise OrchestratorError(f"{path}: input has no rows")
    return packages, first, pair


def validate_prerequisites(config: dict) -> None:
    load_gateway_token()
    observation = config["observation"]
    required = ("functions",) if observation["local_only"] else ("functions", "apkeep", "apkeep_ini")
    for key in required:
        path = Path(observation[key])
        if not path.is_file():
            raise OrchestratorError(f"Observation prerequisite missing: {path}")
    if not observation["local_only"] and not os.access(observation["apkeep"], os.X_OK):
        raise OrchestratorError(f"Observation apkeep is not executable: {observation['apkeep']}")
    for tool in ("readelf", "c++filt"):
        if shutil.which(tool) is None:
            raise OrchestratorError(f"Observation needs {tool} on PATH")
    from DynamicCodeAnalysis.runtime_paths import validate_runtime
    validate_runtime()


def stage_mode(stage: str, mode: str, smoke: bool = False) -> str | None:
    if stage in ("sampling", "expectation"):
        return None
    if smoke:
        return "all" if stage == "dynamic" else "analysis"
    return "pipeline" if mode == "filter" else "analysis"


def stage_output(stage: str, config: dict, run_root: Path, smoke: bool = False) -> Path:
    configured = config[stage]["output"]
    return Path(configured) if configured and not smoke else run_root / "data" / f"{stage}.jsonl"


def stage_command(stage: str, config: dict, source: Path, output: Path, mode: str,
                  *, smoke: bool = False) -> list[str]:
    command = [sys.executable, str(ROOT / ("DynamicCodeAnalysis" if stage == "dynamic" else
                                        stage.capitalize()) / "run.py"),
               "--input", str(source), "--output", str(output)]
    selected_mode = stage_mode(stage, mode, smoke)
    if selected_mode:
        command.extend(("--mode", selected_mode))
    for key, value in config[stage].items():
        if key == "output" or value is None:
            continue
        if smoke and key in ("log_file", "batch_output"):
            continue
        if stage == "observation" and key == "batch_output" and selected_mode != "pipeline":
            continue
        if smoke and stage == "dynamic" and key == "explore_steps":
            value = min(value, SMOKE_EXPLORE_STEPS)
        option = "--" + OPTION_NAMES.get(key, key.replace("_", "-"))
        if key in BOOL_KEYS[stage]:
            if value:
                command.append(option)
        elif isinstance(value, list):
            command.extend((option, *(str(item) for item in value)))
        else:
            command.extend((option, str(value)))
    return command


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         prefix=f".{path.name}.", delete=False) as stream:
            staged = Path(stream.name)
            json.dump(state, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def make_logger(path: Path) -> logging.Logger:
    path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("micalign.orchestrator")
    logger.setLevel(logging.INFO)
    for handler in logger.handlers:
        handler.close()
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(path, encoding="utf-8")):
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def execute_stage(command: list[str], run_root: Path, log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["MICALIGN_RUN_ROOT"] = str(run_root)
    with log_path.open("w", encoding="utf-8") as stage_log:
        with subprocess.Popen(command, cwd=ROOT, env=environment,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, bufsize=1) as process:
            assert process.stdout is not None
            for line in process.stdout:
                stage_log.write(line)
                stage_log.flush()
                print(line, end="", flush=True)
            status = process.wait()
    if status:
        raise OrchestratorError(f"{Path(command[1]).parent.name} exited {status}; log: {log_path}")


def output_packages(path: Path, stage: str) -> list[str]:
    if not path.is_file():
        raise OrchestratorError(f"{stage} did not create its output: {path}")
    packages = []
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise OrchestratorError(f"{stage} output line {number}: {error}") from error
            if not isinstance(row, dict) or not isinstance(row.get("pkg"), str):
                raise OrchestratorError(f"{stage} output line {number} lacks pkg")
            if stage in REQUIRED_FIELDS and REQUIRED_FIELDS[stage] not in row:
                raise OrchestratorError(f"{stage} output line {number} lacks {REQUIRED_FIELDS[stage]}")
            packages.append(row["pkg"])
    if len(set(packages)) != len(packages):
        raise OrchestratorError(f"{stage} output contains duplicate packages")
    return packages


def verify_output(stage: str, output: Path, source_packages: list[str],
                  sample_size: int | None = None) -> list[str]:
    packages = output_packages(output, stage)
    if stage == "sampling":
        if sample_size is None:
            if packages != source_packages:
                raise OrchestratorError("Skipped Sampling input changed")
            return packages
        if len(packages) != sample_size:
            raise OrchestratorError(f"Sampling produced {len(packages)} rows, expected {sample_size}")
        iterator = iter(source_packages)
        if not all(any(candidate == pkg for candidate in iterator) for pkg in packages):
            raise OrchestratorError("Sampling output is not an ordered input subset")
    elif packages != source_packages:
        raise OrchestratorError(f"{stage} output package count or order differs from input")
    return packages


def verify_deterministic_sample(source: Path, output: Path, size: int, seed: int,
                                run_root: Path) -> None:
    with tempfile.TemporaryDirectory(dir=run_root) as directory:
        expected = Path(directory) / "expected.jsonl"
        sample_jsonl(source, expected, size, seed)
        if sha256_file(expected) != sha256_file(output):
            raise OrchestratorError(f"Existing Sampling output does not match input, size and seed: {output}")


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")


def bounded_dynamic_smoke_pass(row: dict, cap_steps: int) -> bool:
    """A deliberate MobileRun step cap proves the device path without a full exploration."""
    if (row.get("dynamicInstallStatus") != "completed" or
            row.get("dynamicUninstallStatus") != "completed" or
            row.get("dynamicExplorationStatus") != "failed" or
            row.get("dynamicExplorationError") != "MobileRun exited 1"):
        return False
    log_ref, frida_ref = row.get("dynamicMobileRunLog"), row.get("dynamicFridaLog")
    if not isinstance(log_ref, str) or not isinstance(frida_ref, str):
        return False
    log = Path(log_ref)
    frida = Path(frida_ref)
    log = log if log.is_absolute() else ROOT / log
    frida = frida if frida.is_absolute() else ROOT / frida
    try:
        return (frida.is_file() and frida.stat().st_size > 0 and
                f"Reached max step count of {cap_steps} steps" in log.read_text(
                    encoding="utf-8", errors="replace"))
    except OSError:
        return False


def verify_smoke_result(stage: str, path: Path, cap_steps: int = SMOKE_EXPLORE_STEPS) -> bool:
    with path.open(encoding="utf-8") as stream:
        row = json.loads(stream.readline())
    bounded = stage == "dynamic" and bounded_dynamic_smoke_pass(row, cap_steps)
    checks = {
        "expectation": row.get("expectation_status") == "classified",
        "declaration": (row.get("declaration_status") == "classified" and
                        row.get("declaration_model") is not None),
        "observation": row.get("observation_status") == "ok",
        "dynamic": ((row.get("dynamicRunStatus") == "completed" and
                     row.get("dynamicInstallStatus") == "completed" and
                     row.get("dynamicUninstallStatus") == "completed") or
                    bounded),
    }
    if stage in checks and not checks[stage]:
        raise OrchestratorError(f"Live smoke test failed in {stage}: {path}")
    return bounded


def run_smoke(config: dict, first: dict, pair: list[dict], mode: str,
              run_root: Path, attempt: int, logger: logging.Logger,
              skip_sampling: bool = False) -> None:
    smoke_root = run_root / "smoke" / f"attempt-{attempt}"
    smoke_root.mkdir(parents=True, exist_ok=False)
    first_input = smoke_root / "first.jsonl"
    write_rows(first_input, [first])
    source = first_input
    if not skip_sampling and len(pair) >= 2:
        pair_input = smoke_root / "pair.jsonl"
        write_rows(pair_input, pair)
        sample_output = stage_output("sampling", config, smoke_root, True)
        command = stage_command("sampling", {**config, "sampling": {**config["sampling"], "size": 1}},
                                pair_input, sample_output, mode, smoke=True)
        logger.info("Smoke Sampling started")
        execute_stage(command, smoke_root, smoke_root / "logs/sampling.log")
        verify_output("sampling", sample_output, [row["pkg"] for row in pair], 1)
        logger.info("Smoke Sampling passed")
    for stage in STAGES[1:]:
        output = stage_output(stage, config, smoke_root, True)
        command = stage_command(stage, config, source, output, mode, smoke=True)
        logger.info("Smoke %s started", stage)
        execute_stage(command, smoke_root, smoke_root / "logs" / f"{stage}.log")
        verify_output(stage, output, [first["pkg"]])
        bounded = verify_smoke_result(stage, output, min(config["dynamic"]["explore_steps"],
                                                        SMOKE_EXPLORE_STEPS))
        if bounded:
            logger.info("Smoke %s passed at the expected step cap; exploration is incomplete", stage)
        else:
            logger.info("Smoke %s passed", stage)
        source = output


def run_pipeline(input_path: Path, config: dict, mode: str, skip_sampling: bool,
                 resume: bool, packages: list[str], first: dict, pair: list[dict]) -> Path:
    identity = {"input": str(input_path), "input_sha256": sha256_file(input_path),
                "config": config, "mode": mode, "skip_sampling": skip_sampling}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    run_root = RUNS / digest[:20]
    if resume and not (run_root / "state.json").is_file():
        raise OrchestratorError(f"No matching run to resume: {run_root}")
    run_root.mkdir(parents=True, exist_ok=True)
    with (run_root / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise OrchestratorError(f"Run is already active: {run_root}") from error
        state_path = run_root / "state.json"
        if resume:
            if not state_path.is_file():
                raise OrchestratorError(f"No matching run to resume: {run_root}")
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if state.get("identity") != identity:
                raise OrchestratorError("Run identity changed; cannot resume")
        else:
            if state_path.exists():
                raise OrchestratorError(f"Run already exists; use --resume: {run_root}")
            outputs = [stage_output(stage, config, run_root) for stage in STAGES
                       if stage != "sampling" or not skip_sampling]
            if len(set(outputs)) != len(outputs) or input_path in outputs:
                raise OrchestratorError("Stage outputs must be distinct from each other and --input")
            for stage, output in zip((stage for stage in STAGES
                                      if stage != "sampling" or not skip_sampling), outputs):
                if output.exists():
                    raise OrchestratorError(f"Untracked {stage} output already exists: {output}")
            state = {"version": 1, "identity": identity, "stages": {}, "smoke_attempts": 0}
            save_state(state_path, state)
        logger = make_logger(run_root / "logs/orchestrator.log")
        logger.info("Run %s %s input=%s rows=%d", digest[:20], "resumed" if resume else "started",
                    input_path, len(packages))
        try:
            validate_prerequisites(config)
        except Exception:
            logger.exception("Local prerequisite check failed")
            raise
        state["smoke_attempts"] += 1
        state["smoke_passed"] = False
        save_state(state_path, state)
        try:
            run_smoke(config, first, pair, mode, run_root, state["smoke_attempts"], logger,
                      skip_sampling)
        except Exception:
            logger.exception("Live smoke test failed; logs in %s", run_root / "smoke" /
                             f"attempt-{state['smoke_attempts']}")
            raise
        state["smoke_passed"] = True
        save_state(state_path, state)
        source, current_packages = input_path, packages
        for stage in STAGES:
            output = source if stage == "sampling" and skip_sampling else stage_output(stage, config, run_root)
            record = state["stages"].get(stage)
            if record and record.get("status") == "complete":
                if (record.get("input") != str(source) or
                        record.get("input_sha256") != sha256_file(source) or
                        record.get("output") != str(output) or
                        record.get("output_sha256") != sha256_file(output)):
                    raise OrchestratorError(f"Completed {stage} artifact changed; cannot resume")
                next_packages = verify_output(stage, output, current_packages,
                                              config["sampling"]["size"] if stage == "sampling" and not skip_sampling else None)
                if stage == "sampling" and not skip_sampling:
                    verify_deterministic_sample(source, output, config["sampling"]["size"],
                                                config["sampling"]["seed"], run_root)
                logger.info("Resume: verified and skipped completed %s", stage)
            elif stage == "sampling" and skip_sampling:
                save_state(run_root / "data/run_manifest.json", {"sampling": manifest_ref(source)})
                next_packages = current_packages
            elif stage == "sampling" and output.exists():
                verify_deterministic_sample(source, output, config["sampling"]["size"],
                                            config["sampling"]["seed"], run_root)
                next_packages = verify_output(stage, output, current_packages, config["sampling"]["size"])
                logger.info("Recovered completed Sampling output %s", output)
            else:
                if record and record.get("input_sha256") != sha256_file(source):
                    raise OrchestratorError(f"Incomplete {stage} checkpoint belongs to a different input")
                if record is None and output.exists():
                    raise OrchestratorError(f"Untracked {stage} output already exists: {output}")
                attempt = (record or {}).get("attempts", 0) + 1
                state["stages"][stage] = {"status": "running", "attempts": attempt,
                                           "input": str(source), "input_sha256": sha256_file(source),
                                           "output": str(output)}
                save_state(state_path, state)
                logger.info("%s attempt %d started input=%s output=%s", stage, attempt, source, output)
                started = time.monotonic()
                log_path = run_root / "logs" / f"{stage}-attempt-{attempt}.log"
                try:
                    command = stage_command(stage, config, source, output, mode)
                    execute_stage(command, run_root, log_path)
                    next_packages = verify_output(stage, output, current_packages,
                                                  config["sampling"]["size"] if stage == "sampling" else None)
                except Exception:
                    logger.exception("%s attempt %d failed after %.1f seconds; log=%s",
                                     stage, attempt, time.monotonic() - started, log_path)
                    raise
                logger.info("%s attempt %d completed rows=%d seconds=%.1f", stage, attempt,
                            len(next_packages), time.monotonic() - started)
            state["stages"][stage] = {**state["stages"].get(stage, {}),
                                       "status": "complete", "input": str(source),
                                       "input_sha256": sha256_file(source), "output": str(output),
                                       "output_sha256": sha256_file(output),
                                       "rows": len(next_packages)}
            save_state(state_path, state)
            source, current_packages = output, next_packages
        logger.info("Pipeline complete output=%s rows=%d", source, len(current_packages))
        return source


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="existing local JSONL input")
    parser.add_argument("--mode", choices=("analysis", "filter"), default="filter")
    parser.add_argument("--skipSampling", "--skip-sampling", action="store_true", dest="skip_sampling")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    try:
        if "://" in args.input:
            raise OrchestratorError("--input must be a local filesystem path")
        input_path = Path(args.input).resolve()
        config = load_config(args.config.resolve())
        packages, first, pair = validate_input(input_path)
        if not args.skip_sampling and config["sampling"]["size"] >= len(packages):
            raise OrchestratorError("Sampling size must be smaller than the input row count")
        if str(input_path) in [value for stage in config.values() for key, value in stage.items()
                               if key in ("output", "batch_output")]:
            raise OrchestratorError("Configured output must differ from --input")
        result = run_pipeline(input_path, config, args.mode, args.skip_sampling,
                              args.resume, packages, first, pair)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Full pipeline output: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
