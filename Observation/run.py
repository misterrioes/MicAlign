"""Observe Declaration rows in analysis or pipeline mode and retain the full cohort."""

from __future__ import annotations

import argparse
import hashlib
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_common import (DATA, RUN_ROOT, read_jsonl, record_stage, resolve_manifest_ref,
                        stage_input, stage_output, write_jsonl)
import batchPipeline as batch
from downloadAPKS import (BASE, DEFAULT_APKEEP, DEFAULT_APKEEP_INI,
                          DEFAULT_APK_DIRECTORY, configure_logging, read_json, write_json)
from scanFunctionReferences import DEFAULT_FUNCTIONS

LOGGER = logging.getLogger(__name__)
WORK = RUN_ROOT / "observation_work" if RUN_ROOT else BASE / "work"
NATIVE_DONE = {"ok", "no_native_libraries"}


def eligible(row: dict, mode: str = "pipeline") -> bool:
    if mode == "analysis":
        return True
    if mode != "pipeline":
        raise ValueError(f"Unknown Observation mode: {mode}")
    return all(type(row.get(key)) in (int, float) and row[key] == 0
               for key in ("expectation_value", "declaration_value"))


def input_tag(source: Path) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def merge_results(rows: list[dict], selected_results: list[dict],
                  mode: str = "pipeline") -> list[dict]:
    selected = [row for row in rows if eligible(row, mode)]
    if len(selected_results) != len(selected):
        raise ValueError(f"Observation output is incomplete: {len(selected_results)}/{len(selected)}")
    for index, (source, result) in enumerate(zip(selected, selected_results), 1):
        if result.get("pkg") != source["pkg"] or any(
            result.get(key) != value for key, value in source.items()
        ):
            raise ValueError(f"Observation result differs from selected input at row {index}")
        if not batch.valid_result(result, source["pkg"]):
            raise ValueError(f"Invalid observation result for {source['pkg']}")
    by_package = {row["pkg"]: row for row in selected_results}
    merged = []
    for row in rows:
        if eligible(row, mode):
            merged.append(by_package[row["pkg"]])
        else:
            merged.append({**row, "status": "not_selected",
                           "observation_status": "skipped",
                           "observation_skip_reason": "expectation_or_declaration_not_zero",
                           "static_microphone_evidence": None,
                           "native_audio_evidence": None,
                           "native_analysis_status": None})
    return merged


def needs_rerun(row: dict) -> bool:
    """Select native results produced before the JNI candidate scan existed."""
    return row.get("native_analysis_status") in NATIVE_DONE and "native_jni_matches" not in row


def observation_path() -> Path:
    manifest = BASE.parent / "data/run_manifest.json"
    value = read_json(manifest).get("observation")
    if not isinstance(value, str):
        raise ValueError(f"No Observation output recorded in {manifest}")
    return resolve_manifest_ref(value)


def original_input(observations: Path) -> Path:
    run_manifest = BASE.parent / "data/run_manifest.json"
    if run_manifest.exists():
        state = read_json(run_manifest)
        value = state.get("observation")
        if isinstance(value, str) and resolve_manifest_ref(value) == observations.resolve():
            value = state.get("declaration")
            if isinstance(value, str):
                return resolve_manifest_ref(value)
    manifest = batch.work_directory(observations) / "manifest.json"
    value = read_json(manifest).get("input")
    if not isinstance(value, str):
        raise ValueError(f"No source input recorded in {manifest}")
    return Path(value)


def merge_rows(original: list[dict], rerun: list[dict], targets: set[str]) -> tuple[list[dict], list[str]]:
    """Keep the old row when a JNI rerun fails."""
    by_package = {row["pkg"]: row for row in rerun}
    if set(by_package) != targets or len(by_package) != len(rerun):
        raise ValueError("Rerun output does not contain exactly the selected packages")
    merged = []
    failed = []
    for row in original:
        package = row["pkg"]
        if package not in targets:
            merged.append(row)
            continue
        replacement = by_package[package]
        if replacement.get("observation_status") != "ok":
            failed.append(package)
            merged.append(row)
        elif replacement.get("native_analysis_status") in NATIVE_DONE and "native_jni_matches" not in replacement:
            raise ValueError(f"JNI scan result missing for {package}")
        else:
            merged.append(replacement)
    return merged, failed


def rerun_native_jni(argv: list[str]) -> int:
    """Write a new full-cohort output for old native rows lacking JNI candidates."""
    parser = argparse.ArgumentParser(description=rerun_native_jni.__doc__)
    parser.add_argument("--observations", type=Path, help="Existing full Observation output; defaults to the run manifest")
    parser.add_argument("--input", type=Path, help="Original Declaration input; defaults to the run manifest")
    parser.add_argument("--output", type=Path, help="New full Observation output; defaults to a _jni_rerun sibling")
    parser.add_argument("--processes", type=int, default=1)
    parser.add_argument("--apk-directory", type=Path, default=DEFAULT_APK_DIRECTORY)
    parser.add_argument("--functions", type=Path, default=DEFAULT_FUNCTIONS)
    parser.add_argument("--apkeep", type=Path, default=DEFAULT_APKEEP)
    parser.add_argument("--apkeep-ini", type=Path, default=DEFAULT_APKEEP_INI)
    parser.add_argument("--split-apks", action="store_true")
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--worker-timeout", type=float, default=3600)
    parser.add_argument("--dry-run", action="store_true", help="Print the selected count without downloading or writing")
    args = parser.parse_args(argv)
    if args.processes < 1 or args.worker_timeout <= 0:
        parser.error("--processes and --worker-timeout must be positive")

    observations = (args.observations or observation_path()).resolve()
    input_path = (args.input or original_input(observations)).resolve()
    output = (args.output or observations.with_name(f"{observations.stem}_jni_rerun.jsonl")).resolve()
    if len({observations, input_path, output}) != 3:
        parser.error("Input, existing observations, and new output must be different files")

    source_rows = list(batch.sample_packages(input_path))
    original_rows = list(batch.sample_packages(observations))
    source_by_package = {row["pkg"]: row for row in source_rows}
    if len(source_rows) != len(original_rows) or [row["pkg"] for row in source_rows] != [row["pkg"] for row in original_rows]:
        raise ValueError("Observation output does not match the original input cohort and order")
    for row in original_rows:
        if any(row.get(key) != value for key, value in source_by_package[row["pkg"]].items()):
            raise ValueError(f"Observation output differs from original input for {row['pkg']}")

    selected = [source_by_package[row["pkg"]] for row in original_rows if needs_rerun(row)]
    targets = {row["pkg"] for row in selected}
    print(f"Selected {len(selected)} of {len(original_rows)} apps for JNI-aware native rerun")
    if args.dry_run:
        return 0
    if not selected:
        batch.write_jsonl(output, original_rows)
        print(f"No reruns needed; full output: {output}")
        return 0

    work = batch.work_directory(output) / "jni-rerun"
    selected_input = work / "selected-input.jsonl"
    selected_output = work / "selected-output.jsonl"
    selection_manifest = work / "selection.json"
    expected = {
        "observations": str(observations), "observations_sha256": batch.file_sha256(observations),
        "input": str(input_path), "input_sha256": batch.file_sha256(input_path),
        "functions": str(args.functions.resolve()), "functions_sha256": batch.file_sha256(args.functions),
        "packages": [row["pkg"] for row in selected],
    }
    if selection_manifest.exists():
        if read_json(selection_manifest) != expected:
            raise ValueError(f"Source files or selected apps changed since {selection_manifest} was created")
        if list(batch.sample_packages(selected_input)) != selected:
            raise ValueError(f"Selected input changed: {selected_input}")
    else:
        if work.exists() and any(work.iterdir()):
            if {path.name for path in work.iterdir()} != {selected_input.name} or list(batch.sample_packages(selected_input)) != selected:
                raise ValueError(f"Existing rerun work has no selection manifest: {work}")
        else:
            batch.write_jsonl(selected_input, selected)
        write_json(selection_manifest, expected)

    batch.run(selected_input, selected_output, processes=args.processes, retry_all=True,
              apk_directory=args.apk_directory, functions_json=args.functions,
              apkeep=args.apkeep, apkeep_ini=args.apkeep_ini, local_only=args.local_only,
              split_apks=args.split_apks, worker_timeout=args.worker_timeout)
    if batch.file_sha256(observations) != expected["observations_sha256"]:
        raise ValueError("Existing Observation output changed during the rerun")
    rerun_rows = list(batch.sample_packages(selected_output))
    merged, failed = merge_rows(original_rows, rerun_rows, targets)
    batch.write_jsonl(output, merged)
    print(f"Updated {len(selected) - len(failed)} apps; retained {len(failed)} original rows after failed reruns")
    print(f"Full output: {output}")
    if failed:
        print("Failed reruns: " + ", ".join(failed))
    return int(bool(failed))


def main(argv: list[str] | None = None) -> int | None:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "rerun-native-jni":
        return rerun_native_jni(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Declaration result; default: recorded stage result")
    parser.add_argument("--output", type=Path, help="full-cohort Observation output")
    parser.add_argument("--mode", choices=("analysis", "pipeline"), default="analysis",
                        help="analysis: every row (default); pipeline: both expectation and declaration zero")
    parser.add_argument("--batch-output", type=Path, help="selected-app batch output; pipeline mode only")
    parser.add_argument("--prepare-only", action="store_true",
                        help="write the selected input for per-app commands without starting APK analysis")
    parser.add_argument("--processes", type=int, default=1)
    parser.add_argument("--retry-all", action="store_true")
    parser.add_argument("--local-only", action="store_true")
    parser.add_argument("--split-apks", action="store_true")
    parser.add_argument("--worker-timeout", type=float, default=3600)
    parser.add_argument("--apk-directory", type=Path, default=DEFAULT_APK_DIRECTORY)
    parser.add_argument("--functions", type=Path, default=DEFAULT_FUNCTIONS)
    parser.add_argument("--apkeep", type=Path, default=DEFAULT_APKEEP)
    parser.add_argument("--apkeep-ini", type=Path, default=DEFAULT_APKEEP_INI)
    args = parser.parse_args(argv)
    if args.processes < 1 or args.worker_timeout <= 0:
        parser.error("--processes and --worker-timeout must be positive")
    if args.mode == "analysis" and args.batch_output is not None:
        parser.error("--batch-output is only available in pipeline mode")

    source = stage_input("observation", args.input)
    tag = input_tag(source)
    output = stage_output(source, f"Ob-java_native-{args.mode}-{tag}", args.output)
    selected_path = WORK / f"selected_input_{args.mode}_{tag}.jsonl"
    batch_output = (args.batch_output.resolve() if args.batch_output else
                    DATA / f"{source.stem}_Ob-batch-pipeline-{tag}.jsonl")
    paths = [source.resolve(), output.resolve(), selected_path.resolve(),
             (WORK / "selected_input.jsonl").resolve()]
    if args.mode == "pipeline":
        paths.append(batch_output.resolve())
    if len(set(paths)) != len(paths):
        parser.error("Input, selected inputs, batch output, and full output must be distinct")

    rows = read_jsonl(source)
    selected = [row for row in rows if eligible(row, args.mode)]
    write_jsonl(selected_path, selected)
    write_jsonl(WORK / "selected_input.jsonl", selected)
    LOGGER.info("Selected %d of %d apps for Observation in %s mode", len(selected), len(rows), args.mode)
    if args.prepare_only:
        print(f"Prepared {len(selected)} of {len(rows)} apps in {selected_path}")
        return

    selected_results = []
    if selected:
        batch_input = source if args.mode == "analysis" else selected_path
        batch_result = output if args.mode == "analysis" else batch_output
        configure_logging("INFO", batch.work_directory(batch_result.resolve()) / "coordinator.log")
        batch.run(batch_input, batch_result, processes=args.processes,
                  retry_all=args.retry_all, local_only=args.local_only,
                  split_apks=args.split_apks, worker_timeout=args.worker_timeout,
                  apk_directory=args.apk_directory, functions_json=args.functions,
                  apkeep=args.apkeep, apkeep_ini=args.apkeep_ini)
        selected_results = read_jsonl(batch_result)
    merged = merge_results(rows, selected_results, args.mode)
    if args.mode == "pipeline" or not selected:
        write_jsonl(output, merged)
    record_stage("observation", output)
    counts = {status: sum(row["observation_status"] == status for row in merged)
              for status in ("ok", "failed", "skipped")}
    print(f"Saved {len(merged)} rows to {output}; eligible={len(selected)}; "
          f"ok={counts['ok']}; failed={counts['failed']}; skipped={counts['skipped']}")
    if args.mode == "pipeline" and selected:
        print(f"Selected-app batch output: {batch_output}")


if __name__ == "__main__":
    raise SystemExit(main())
