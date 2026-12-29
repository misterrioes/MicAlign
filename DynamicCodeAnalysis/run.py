"""Explore all apps, static-negative apps, or the full pipeline's candidates."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_common import DATA, read_jsonl, record_stage, stage_input, stage_output, write_jsonl
import run_dynamic_analysis as dynamic
from runtime_paths import WORK, validate_runtime

STATIC_FIELDS = ("static_microphone_evidence", "native_audio_evidence")
PIPELINE_FIELDS = ("expectation_value", "declaration_value")
MODES = ("all", "analysis", "pipeline")


def numeric_zero(row: dict, field: str) -> bool:
    return type(row.get(field)) in (int, float) and row[field] == 0


def eligible(row: dict, mode: str) -> bool:
    if mode == "all":
        return True
    if row.get("observation_status") != "ok" or not all(
        numeric_zero(row, field) for field in STATIC_FIELDS
    ):
        return False
    if mode == "analysis":
        return True
    if mode == "pipeline":
        return all(numeric_zero(row, field) for field in PIPELINE_FIELDS)
    raise ValueError(f"Unknown dynamic mode: {mode}")


def input_tag(source: Path) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def skip_reason(row: dict, mode: str) -> str:
    if mode == "pipeline" and not all(numeric_zero(row, field) for field in PIPELINE_FIELDS):
        return "expectation_or_declaration_not_zero"
    if row.get("status") == "store_listing_404":
        return "store_listing_404"
    if row.get("observation_status") == "failed":
        return "observation_failed"
    if row.get("observation_status") != "ok":
        return "observation_not_completed"
    if row.get("static_microphone_evidence") == 1:
        return "java_audio_evidence"
    if row.get("native_audio_evidence") == 1:
        return "native_audio_evidence"
    return "observation_inconclusive"


def combined_observation_value(row: dict) -> int | None:
    """Summarize positive evidence, preserving unknown results as null."""
    if any(type(row.get(field)) in (int, float) and row[field] == 1
           for field in ("static_microphone_evidence", "native_audio_evidence",
                         "dynamic_audio_evidence")) or row.get("dynamicHookTriggered") is True:
        return 1
    if (row.get("observation_status") == "ok"
            and row.get("dynamicExplorationStatus") == "completed"
            and all(type(row.get(field)) in (int, float) and row[field] == 0
                    for field in ("static_microphone_evidence", "native_audio_evidence",
                                  "dynamic_audio_evidence"))
            and row.get("dynamicHookTriggered") is False):
        return 0
    return None


def merge_results(rows: list[dict], candidate_results: list[dict], mode: str) -> list[dict]:
    candidates = [row for row in rows if eligible(row, mode)]
    if len(candidate_results) != len(candidates):
        raise ValueError(f"Dynamic candidate output is incomplete: {len(candidate_results)}/{len(candidates)}")
    for index, (source, result) in enumerate(zip(candidates, candidate_results), 1):
        if result.get("pkg") != source["pkg"] or any(
            result.get(key) != value for key, value in source.items()
        ):
            raise ValueError(f"Dynamic result differs from candidate input at row {index}")
    by_package = {row["pkg"]: row for row in candidate_results}
    merged = []
    for row in rows:
        if eligible(row, mode):
            result = by_package[row["pkg"]]
            combined = {**result,
                        "dynamic_audio_evidence": dynamic.audio_evidence_from_permission(result),
                        "dynamicRunStatus": result.get("dynamicExplorationStatus", "not_attempted")}
            combined.pop("dynamicSkipReason", None)
        else:
            combined = {**row, "dynamicRunStatus": "not_required",
                        "dynamic_audio_evidence": None,
                        "dynamicSkipReason": skip_reason(row, mode)}
        combined["observation_value"] = combined_observation_value(combined)
        merged.append(combined)
    return merged


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=MODES, default="all",
                        help="all requires --input; analysis and pipeline may use the manifest")
    parser.add_argument("--input", type=Path, help="input JSONL; required for all mode")
    parser.add_argument("--output", type=Path, help="full-cohort dynamic output")
    parser.add_argument("--device", default=dynamic.DEVICE)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--explore-steps", type=int, default=120,
                        help="maximum MobileRun steps per app exploration (default: 120)")
    parser.add_argument("--resume-mode", choices=dynamic.RESUME_MODES,
                        default="untouched")
    parser.add_argument("--prepare-only", action="store_true",
                        help="write candidate input without starting phone analysis")
    args = parser.parse_args()
    if args.retries < 0 or args.explore_steps < 1:
        parser.error("--retries must be nonnegative and --explore-steps positive")
    if args.mode == "all" and args.input is None:
        parser.error("--mode all requires --input")
    source = stage_input("dynamic", args.input)
    tag = input_tag(source)
    output = stage_output(source, f"Dy-{args.mode}-{tag}-mobilerun_frida", args.output)
    candidate_path = WORK / f"{source.stem}_Dy-{args.mode}-candidates-{tag}.jsonl"
    candidate_result = DATA / f"{source.stem}_Dy-{args.mode}-candidate_results-{tag}.jsonl"
    if len({source.resolve(), output.resolve(), candidate_path.resolve(), candidate_result.resolve()}) != 4:
        parser.error("Input, candidate input, candidate result, and full output must be distinct")
    rows = read_jsonl(source)
    candidates = [row for row in rows if eligible(row, args.mode)]
    write_jsonl(candidate_path, candidates)
    write_jsonl(WORK / "candidate_input.jsonl", candidates)
    if args.prepare_only:
        print(f"Prepared {len(candidates)} of {len(rows)} apps in {candidate_path}")
        return
    if candidates:
        validate_runtime()
        dynamic.run(candidate_path, candidate_result, device=args.device,
                    retries=args.retries, resume_mode=args.resume_mode,
                    explore_steps=args.explore_steps,
                    log_dir=WORK / "logs" / args.mode / tag)
        candidate_results = read_jsonl(candidate_result)
    else:
        write_jsonl(candidate_result, [])
        candidate_results = []
    merged = merge_results(rows, candidate_results, args.mode)
    write_jsonl(output, merged)
    record_stage("dynamic", output)
    print(f"Saved {len(merged)} rows to {output}; dynamic candidates={len(candidates)}")


if __name__ == "__main__":
    main()
