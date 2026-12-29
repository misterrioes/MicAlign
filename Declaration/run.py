"""Classify app policies in analysis or pipeline mode and retain the full cohort."""

import argparse
import hashlib
import math
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_common import DATA, RUN_ROOT, load_gateway_token, read_jsonl, record_stage, slug, stage_input, stage_output, write_jsonl

VALUES = {"undeclared": 0, "uncertain": 0.5, "declared": 1}
WORK_ROOT = (RUN_ROOT / "declaration_work" if RUN_ROOT else
             Path(__file__).resolve().parent / "work/policy_crawl")


def eligible(row, mode="pipeline"):
    if mode == "analysis":
        return True
    if mode != "pipeline":
        raise ValueError(f"Unknown Declaration mode: {mode}")
    value = row.get("expectation_value")
    return type(value) in (int, float) and value == 0


def input_tag(source):
    """Keep checkpoints from different consensus file contents separate."""
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def merge_results(rows, analyzed, crawl_log, model, retry_model, policy, mode="analysis"):
    merged = []
    for row in rows:
        if not eligible(row, mode):
            merged.append({**row, "declaration_value": None,
                           "declaration_model": None,
                           "declaration_fallback_model": retry_model,
                           "declaration_status": "skipped"})
            continue
        pkg = row["pkg"]
        classification = analyzed.get(pkg)
        label = classification.get(policy.LABEL_KEY) if classification else None
        failure = crawl_log.get(pkg, {})
        policy_unavailable = (classification is None and failure.get("stage") == "policy"
                              and failure.get("status") in {"failed", "skipped_failed"})
        result = {**row}
        if classification:
            result.update({key: classification.get(key) for key in policy.ANALYSIS_KEYS})
            for key in ("crawled_policy_url", "store_privacy_policy_url", "crawl_method"):
                result[key] = classification.get(key)
        elif policy_unavailable:
            label = "undeclared"
            result.update({
                policy.LABEL_KEY: label,
                policy.RANGE_KEY: policy.BUCKETS[label],
                policy.EXPLANATION_KEY: "Policy unavailable; assigned undeclared by fallback rule.",
                policy.EVIDENCE_KEY: None,
            })
        result["declaration_value"] = VALUES.get(label)
        result["declaration_model"] = model if classification else None
        result["declaration_fallback_model"] = retry_model
        result["declaration_status"] = "classified" if label in VALUES else "unknown"
        if policy_unavailable:
            result["declaration_error"] = failure.get("error") or "Policy unavailable"
        elif label not in VALUES:
            result["declaration_error"] = (classification or {}).get(policy.EXPLANATION_KEY) or failure.get("error") or "Policy unavailable"
        merged.append(result)
    return merged


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--mode", choices=("analysis", "pipeline"), default="analysis",
                        help="analysis: every row (default); pipeline: only expectation_value == 0")
    parser.add_argument("--model", default="gemma4:31b")
    parser.add_argument("--retry-model")
    parser.add_argument("--APITimeout", "--api-timeout", dest="api_timeout", type=float,
                        default=120,
                        help="Seconds to wait for each model API response (default: 120)")
    parser.add_argument("--chunk-size", "--ChunkSize", type=int, default=20_000,
                        help="Maximum policy text characters per model request (default: 20000)")
    parser.add_argument("--stream", action="store_true",
                        help="Stream model output and log live response progress")
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--retry-declAnaOnly", action="store_true", dest="retry_decl_ana_only",
                        help="Retry failed or missing policy analyses using the saved crawl output")
    parser.add_argument("--force-crawl", action="store_true")
    parser.add_argument("--no-browser", action="store_true",
                        help="disable Firefox fallback for policy and Play Store pages")
    parser.add_argument("--processes", type=int, default=4,
                        help="Parallel processes for policy rating (crawl remains sequential)")
    parser.add_argument("--validation-retries", type=int, default=2,
                        help="Correction attempts for invalid model responses (default: 2)")
    parser.add_argument("--validation-temperature", type=float, default=0.2,
                        help="Temperature for correction attempts (default: 0.2)")
    args = parser.parse_args(argv)
    if args.retry_decl_ana_only and args.force_crawl:
        parser.error("--retry-declAnaOnly cannot be combined with --force-crawl")
    if args.processes < 1:
        parser.error("--processes must be at least one")
    if not math.isfinite(args.api_timeout) or args.api_timeout <= 0:
        parser.error("--APITimeout must be a positive finite number of seconds")
    if args.chunk_size <= 0:
        parser.error("--chunk-size must be a positive number of characters")
    if not args.model.strip() or (args.retry_model is not None and
                                  (not args.retry_model.strip() or args.retry_model == args.model)):
        parser.error("--model must be nonempty; --retry-model must be different and nonempty")
    if args.validation_retries < 0 or not 0 <= args.validation_temperature <= 2:
        parser.error("validation retries must be nonnegative and temperature must be between 0 and 2")
    if __package__:
        from . import minimal_policy_crawler as crawler
        from . import privacy_policy_analysis as policy
    else:
        import minimal_policy_crawler as crawler
        import privacy_policy_analysis as policy
    source = stage_input("declaration", args.input)
    model_tag = slug(args.model) + (f"-fallback-{slug(args.retry_model)}" if args.retry_model else "")
    tag = input_tag(source)
    run_tag = f"{args.mode}-{tag}"
    output = stage_output(source, f"De-{model_tag}-{run_tag}", args.output)
    if output.resolve() == source.resolve():
        parser.error("--output must differ from the expectation input")
    selected_path = DATA / f"{source.stem}_De-selected-{run_tag}.jsonl"
    crawl_output = DATA / f"{source.stem}_De-crawl-{run_tag}.jsonl"
    analyzed_output = DATA / f"{source.stem}_De-{slug(args.model)}-classified-{run_tag}.jsonl"
    if output.resolve() in {path.resolve() for path in (selected_path, crawl_output, analyzed_output)}:
        parser.error("--output must differ from Declaration checkpoint files")
    work = WORK_ROOT / run_tag
    rows = read_jsonl(source)
    selected = [row for row in rows if eligible(row, args.mode)]
    write_jsonl(selected_path, selected)
    if not selected:
        crawled = []
    elif args.retry_decl_ana_only:
        if not crawl_output.is_file():
            parser.error(f"Saved crawl output missing: {crawl_output}")
        crawled = read_jsonl(crawl_output)
    else:
        crawler.run(selected_path, work, crawl_output, retry_failed=args.retry_failed,
                    force=args.force_crawl, browser=not args.no_browser)
        crawled = read_jsonl(crawl_output)
    selected_packages = {row["pkg"] for row in selected}
    if any(row["pkg"] not in selected_packages for row in crawled):
        raise ValueError(f"Crawl output contains an ineligible app: {crawl_output}")
    if crawled:
        os.environ["OLLAMA_REMOTE_TOKEN_NO_BEAR"] = load_gateway_token()
        policy.run(crawl_output, work / "policies/cleaned", analyzed_output,
                   model=args.model, retry_model=args.retry_model,
                   timeout=args.api_timeout,
                   chunk_size=args.chunk_size,
                   stream=args.stream,
                   retry_failed=args.retry_failed or args.retry_decl_ana_only,
                   processes=args.processes,
                   validation_retries=args.validation_retries,
                   validation_temperature=args.validation_temperature,
                   log_path_override=work / "log" / f"{source.stem}_De-{model_tag}_server_calls.jsonl")
        analyzed = {row["pkg"]: row for row in read_jsonl(analyzed_output)}
    else:
        analyzed = {}
    crawl_log = crawler.read_latest_results(work / "log/results.jsonl")
    merged = merge_results(rows, analyzed, crawl_log, args.model, args.retry_model, policy, args.mode)
    write_jsonl(output, merged)
    record_stage("declaration", output)
    print(f"Saved {len(merged)} rows to {output}; eligible={len(selected)}; "
          f"unknown={sum(r['declaration_status'] == 'unknown' for r in merged)}")


if __name__ == "__main__":
    main()
