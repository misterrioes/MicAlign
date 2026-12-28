"""Classify every input app with configurable models and combine their ratings."""

import argparse
from collections import Counter
import hashlib
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from run_common import (DATA, MANIFEST, load_gateway_token, manifest_ref, read_jsonl,
                        record_expectation, record_model, slug, stage_input,
                        write_jsonl)

if __package__:
    from .classify_expectation import (DEFAULT_API_URL, DEFAULT_TIMEOUT, LOG,
                                       classify_many, configure_logging)
else:
    from classify_expectation import (DEFAULT_API_URL, DEFAULT_TIMEOUT, LOG,
                                      classify_many, configure_logging)


DEFAULT_MODELS = ("gemma4:31b", "qwen3.8-flash-next",
                  "mistral-small3.2:24b-instruct-2506-q8_0")
VALUES = {"very unlikely": 0, "unlikely": 0.5,
          "likely": 0.5, "very likely": 1}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_models(models: list[str], *, allow_duplicates: bool = False) -> None:
    if not models or any(not model.strip() for model in models):
        raise ValueError("at least one non-empty model name is required")
    if not allow_duplicates and len(set(models)) != len(models):
        raise ValueError("duplicate model names are not allowed")
    slugs = [slug(model) for model in models]
    if any(not value for value in slugs) or (not allow_duplicates and
                                            len(set(slugs)) != len(slugs)):
        raise ValueError("model names must have distinct, non-empty filename slugs")


def build_model_runs(models: list[str], temperature: float,
                     seeds: list[int] | None) -> list[tuple[str, str, int | None]]:
    """Pair each model occurrence with its seed and give duplicate runs unique IDs."""
    validate_models(models, allow_duplicates=True)
    if seeds is not None and len(seeds) != len(models):
        raise ValueError("--seeds requires exactly one value per --models entry")
    paired = zip(models, seeds if seeds is not None else [None] * len(models))
    entries = []
    for model, seed in paired:
        if seed is not None:
            base = f"{model}@t{float(temperature)!r}-seed{seed}"
        elif temperature != 0:
            base = f"{model}@t{float(temperature)!r}"
        else:
            base = model
        entries.append((base, model, seed))
    counts = Counter(base for base, _, _ in entries)
    occurrences = Counter()
    runs = []
    for base, model, seed in entries:
        occurrences[base] += 1
        name = f"{base}-run{occurrences[base]}" if counts[base] > 1 else base
        runs.append((name, model, seed))
    validate_models([name for name, _, _ in runs])
    return runs


def model_output(source: Path, model: str, source_hash: str) -> Path:
    return DATA / f"{source.stem}_Ex-{slug(model)}-{source_hash[:12]}.jsonl"


def final_output(source: Path, models: list[str], source_hash: str) -> Path:
    model_hash = hashlib.sha256(json.dumps(models, ensure_ascii=False).encode()).hexdigest()[:12]
    return DATA / f"{source.stem}_Ex-consensus-{model_hash}-{source_hash[:12]}.jsonl"


def make_result(row: dict, model: str, bucket, label, explanation, error,
                sampling: dict | None = None) -> dict:
    result = {**row, "ai_bucket": bucket, "ai_label": label,
              "explanation": explanation, "expectation_value": VALUES[label] if label else None,
              "expectation_model": model,
              "expectation_status": "classified" if label else "unrated"}
    if sampling:
        result.update(sampling)
    if error:
        result["expectation_error"] = error
    return result


def run_model(source: Path, output: Path, model: str, rows: list[dict], args,
              source_hash: str, api_model: str | None = None,
              seed: int | None = None) -> None:
    if output.resolve() == source.resolve():
        raise ValueError("Input and model output paths must differ")
    sampling = ({"expectation_api_model": api_model,
                 "expectation_temperature": args.temperature,
                 "expectation_seed": seed} if api_model is not None else {})
    classification_kwargs = {"timeout": args.timeout}
    if api_model is not None:
        classification_kwargs.update(temperature=args.temperature, seed=seed)
    done = read_jsonl(output) if output.exists() else []
    if len(done) > len(rows) or any(
        row.get("expectation_model") != model
        or any(key not in row or row[key] != value for key, value in sampling.items())
        or any(row.get(key) != value for key, value in rows[index].items())
        for index, row in enumerate(done)
    ):
        raise ValueError(f"Existing model output does not match the input prefix: {output}")
    log_path = configure_logging(output, args.log_file)
    failed_indices = ([index for index, row in enumerate(done) if row.get("ai_label") is None]
                      if args.retry_failed else [])
    LOG.info("Starting input=%s output=%s model=%s workers=%d completed=%d retry_failed=%d total=%d",
             source, output, model, args.workers, len(done), len(failed_indices), len(rows))
    token = load_gateway_token() if failed_indices or len(done) < len(rows) else ""
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        if failed_indices:
            for index, (_, bucket, label, explanation, error) in zip(
                failed_indices,
                classify_many([rows[i] for i in failed_indices], api_model or model,
                              args.api_url, token, args.retries, args.workers,
                              **classification_kwargs),
            ):
                done[index] = make_result(rows[index], model, bucket, label,
                                          explanation, error, sampling)
                write_jsonl(output, done)
                LOG.info("Retried %d/%d %s: %s", index + 1, len(rows), rows[index]["pkg"], label)
        with output.open("a", encoding="utf-8") as target:
            for row, bucket, label, explanation, error in classify_many(
                rows[len(done):], api_model or model, args.api_url, token,
                args.retries, args.workers, **classification_kwargs
            ):
                result = make_result(row, model, bucket, label, explanation,
                                     error, sampling)
                target.write(json.dumps(result, ensure_ascii=False, allow_nan=False) + "\n")
                target.flush()
                done.append(result)
                if error:
                    LOG.warning("%d/%d %s unrated: %s", len(done), len(rows), row["pkg"], error)
                else:
                    LOG.info("%d/%d %s %s", len(done), len(rows), row["pkg"], label)
    except Exception:
        LOG.exception("Failed after %d/%d rows; partial output=%s", len(done), len(rows), output)
        raise
    record_model(model, output, source, source_hash)
    LOG.info("Saved %d rows to %s; unrated=%d; log=%s", len(done), output,
             sum(row.get("ai_label") is None for row in done), log_path)


def merge_models(rows: list[dict], paths: dict[str, Path], models: list[str],
                 output: Path) -> int:
    """Align model files and write one full-cohort consensus in input order."""
    if output.resolve() in {path.resolve() for path in paths.values()}:
        raise ValueError("Final output must differ from model outputs")
    model_rows = {}
    for model in models:
        results = read_jsonl(paths[model])
        if len(results) != len(rows):
            raise ValueError(f"Incomplete model output for {model}: {len(results)}/{len(rows)}")
        for index, (source_row, result) in enumerate(zip(rows, results)):
            if result.get("expectation_model") != model or any(
                result.get(key) != value for key, value in source_row.items()
            ):
                raise ValueError(f"Model output mismatch for {model} at row {index + 1}")
            label = result.get("ai_label")
            if ((label is None and result.get("expectation_value") is not None)
                    or (label is not None and
                        (label not in VALUES or result.get("expectation_value") != VALUES[label]))):
                raise ValueError(f"Invalid rating for {model} at row {index + 1}")
        model_rows[model] = results

    merged = []
    for index, source_row in enumerate(rows):
        ratings = {}
        for model in models:
            result = model_rows[model][index]
            ratings[model] = {
                "ai_bucket": result.get("ai_bucket"),
                "ai_label": result.get("ai_label"),
                "explanation": result.get("explanation"),
                "expectation_value": result.get("expectation_value"),
                "expectation_status": result.get("expectation_status"),
                "expectation_error": result.get("expectation_error"),
            }
        values = [rating["expectation_value"] for rating in ratings.values()]
        if any(value not in (0, 0.5, 1) for value in values):
            consensus = None
        else:
            ordered = sorted(values)
            middle = len(ordered) // 2
            consensus = (ordered[middle] if len(ordered) % 2 or ordered[middle - 1] == ordered[middle]
                         else 0.5)
        merged.append({**source_row, "expectation_models": ratings,
                       "expectation_value": consensus,
                       "expectation_status": "classified" if consensus is not None else "unrated"})
    write_jsonl(output, merged)
    record_expectation(output, models)
    return sum(row["expectation_value"] is None for row in merged)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="input JSONL; default: recorded Sampling output")
    parser.add_argument("--models", nargs="+", default=list(DEFAULT_MODELS), metavar="MODEL",
                        help="one entry per run; repeat a name to run it again")
    parser.add_argument("--temperature", type=float, default=0,
                        help="sampling temperature (default: 0)")
    parser.add_argument("--seeds", nargs="+", type=int, metavar="SEED",
                        help="one seed per --models entry, in the same order")
    parser.add_argument("--output", type=Path, help="final consensus JSONL path")
    parser.add_argument("--api-url", default=DEFAULT_API_URL)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="seconds to wait per request (default: 60)")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--log-file", type=Path, help="log path when exactly one model run is selected")
    args = parser.parse_args(argv)
    if not math.isfinite(args.temperature) or args.temperature < 0:
        parser.error("--temperature must be a nonnegative finite number")
    try:
        model_runs = build_model_runs(args.models, args.temperature, args.seeds)
    except ValueError as error:
        parser.error(str(error))
    run_names = [name for name, _, _ in model_runs]
    if args.log_file and len(run_names) != 1:
        parser.error("--log-file requires exactly one model run")
    if args.workers < 1 or args.retries < 0 or not 0 < args.timeout < float("inf"):
        parser.error("workers must be at least 1, retries nonnegative, and timeout positive and finite")
    source = stage_input("expectation", args.input)
    rows = read_jsonl(source)
    source_hash = sha256_file(source)
    paths = {name: model_output(source, name, source_hash) for name in run_names}
    output = args.output.resolve() if args.output else final_output(source, run_names, source_hash)
    if output.resolve() == source.resolve() or output.resolve() in {path.resolve() for path in paths.values()}:
        parser.error("final output must differ from input and model checkpoint files")
    for name, api_model, seed in model_runs:
        run_model(source, paths[name], name, rows, args, source_hash,
                  api_model=api_model if name != api_model else None, seed=seed)
    if sha256_file(source) != source_hash:
        raise ValueError(f"Input changed during classification: {source}")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if (manifest.get("expectation_input") != manifest_ref(source)
            or manifest.get("expectation_source_sha256") != source_hash):
        raise ValueError("Recorded model outputs belong to another input")
    recorded = manifest.get("expectation_models", {})
    if any(recorded.get(name) != manifest_ref(paths[name]) for name in run_names):
        raise ValueError("Selected model files were not recorded for this input")
    unknown = merge_models(rows, paths, run_names, output)
    print(f"Saved {len(rows)} consensus rows to {output}; unknown={unknown}")


if __name__ == "__main__":
    main()
