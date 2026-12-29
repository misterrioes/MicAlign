#!/usr/bin/env python3
"""Classify microphone use expectation for every app in a JSONL sample."""

import argparse
import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import json
import logging
import math
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_common import DATA, RUN_ROOT, load_gateway_token


DEFAULT_API_URL = "https://gateway.snet.tu-berlin.de/echelon/ollama/v1/chat/completions"
DEFAULT_TIMEOUT = 60
LOG = logging.getLogger("expectation")


def configure_logging(output: Path, log_file: Path | None = None) -> Path:
    path = log_file or (RUN_ROOT / "expectation_work/logs" if RUN_ROOT else
                        Path(__file__).resolve().parent / "work/logs") / f"{output.stem}.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    LOG.setLevel(logging.INFO)
    for handler in LOG.handlers:
        handler.close()
    LOG.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.StreamHandler(), logging.FileHandler(path, encoding="utf-8")):
        handler.setFormatter(formatter)
        LOG.addHandler(handler)
    return path
BUCKET_LABELS = {
    "0.0-0.1": "very unlikely",
    "0.1-0.5": "unlikely",
    "0.5-0.9": "likely",
    "0.9-1.0": "very likely",
}
SYSTEM_PROMPT = """You are a security analysis model.

You will receive a JSON object containing:
- "title": the application title
- "description": the application's short description
- "long_description": the application's optional long description

Your task is to place the application into exactly one microphone-likelihood bucket.

Allowed buckets:
- 0.0-0.1: very unlikely
- 0.1-0.5: unlikely
- 0.5-0.9: likely
- 0.9-1.0: very likely

Rules:
- Return one bucket and its exact label from the allowed list.
- Do not return a numeric score.
- Base your reasoning ONLY on the provided title and descriptions.
- Do not invent features not present in the text.
- Use 0.0-0.1 when the text gives no microphone-relevant feature.
- Use 0.1-0.5 for weak or ambiguous hints, such as audio playback, videos without user audio capture, messaging without voice, or generic wording.
- Use 0.5-0.9 for clear but not central microphone evidence, such as voice notes, video calls, speech input, voice assistant, or recording mentioned as one feature among many.
- Use 0.9-1.0 for explicit core microphone use, such as voice chat, calls, audio recording, karaoke, speech recognition, or microphone testing.
- Look for keywords like voice chat, calls, recording, speech recognition, AI assistant, voice memo, open mic, video call, etc.

Return ONLY valid JSON in this exact format:
{
  "bucket": "0.0-0.1",
  "label": "very unlikely",
  "explanation": "short explanation with direct quotes"
}
Example: Input: { "title": "Super Voice Chat", "description": "Talk with friends using real-time voice communication." }
 Output: { "bucket": "0.9-1.0", "label": "very likely", "explanation": "The description contains 'voice communication' and 'talk with friends', which strongly suggest microphone usage." }
"""


class InvalidModelResponse(ValueError):
    """The model replied, but did not provide a valid classification."""


def is_timeout_error(error):
    """Recognize direct socket timeouts and timeouts wrapped by urllib."""
    return isinstance(error, TimeoutError) or (
        isinstance(error, URLError) and isinstance(error.reason, TimeoutError)
    )


def decode_text(value):
    if not isinstance(value, str) or not value:
        return ""
    try:
        return base64.b64decode(value, validate=True).decode("utf-8", errors="replace")
    except (ValueError, UnicodeError):
        return ""


def parse_model_result(content):
    if not isinstance(content, str):
        raise InvalidModelResponse("model response content is not text")
    content = content.strip()
    if content.startswith("```"):
        content = "\n".join(content.splitlines()[1:-1]).strip()
    try:
        result = json.loads(content)
    except json.JSONDecodeError as error:
        raise InvalidModelResponse("model response is not valid JSON") from error
    if not isinstance(result, dict):
        raise InvalidModelResponse("model response is not a JSON object")
    bucket = result.get("bucket")
    if not isinstance(bucket, str) or bucket not in BUCKET_LABELS:
        raise InvalidModelResponse(f"model returned unknown bucket: {bucket!r}")
    label = result.get("label")
    if label != BUCKET_LABELS[bucket]:
        raise InvalidModelResponse(f"model returned invalid label {label!r} for bucket {bucket!r}")
    explanation = result.get("explanation", "")
    return bucket, label, explanation if isinstance(explanation, str) else ""


def classify_app(record, model, api_url, token, retries, open_url=urlopen,
                 timeout=DEFAULT_TIMEOUT, temperature=0, seed=None):
    description = record.get("description") or {}
    if not isinstance(description, dict):
        description = {}
    app_text = {
        "title": decode_text(record.get("label")),
        "description": decode_text(description.get("short")),
        "long_description": decode_text(description.get("long")),
    }
    payload = {
        "model": model,
        "stream": False,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(app_text, ensure_ascii=False)},
        ],
    }
    if seed is not None:
        payload["seed"] = seed
    def request_content(body):
        request = Request(
            api_url,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with open_url(request, timeout=timeout) as response:
            result = json.load(response)
        return result["choices"][0]["message"]["content"]

    for attempt in range(retries + 1):
        try:
            content = request_content(payload)
            return (*parse_model_result(content), None)
        except InvalidModelResponse as error:
            if attempt == retries:
                LOG.warning("%s returned invalid output after %d attempts; requesting correction: %s",
                            record.get("pkg", "<unknown>"), attempt + 1, error)
                repair = {
                    **payload,
                    "temperature": 0.2 if temperature == 0 else temperature,
                    "messages": [
                        *payload["messages"],
                        {"role": "assistant", "content": content if isinstance(content, str)
                         else json.dumps(content, ensure_ascii=False)},
                        {"role": "user", "content": (
                            "Your previous response was invalid. Reconsider the app and return only "
                            "a JSON object with one of these exact bucket and label pairs: "
                            "0.0-0.1 / very unlikely; 0.1-0.5 / unlikely; "
                            "0.5-0.9 / likely; 0.9-1.0 / very likely."
                        )},
                    ],
                }
                try:
                    corrected = request_content(repair)
                except (TimeoutError, URLError) as correction_error:
                    if not is_timeout_error(correction_error):
                        raise
                    return None, None, None, f"Correction request timed out: {correction_error}"
                try:
                    return (*parse_model_result(corrected), None)
                except InvalidModelResponse as correction_error:
                    failure = f"Invalid model response after correction: {correction_error}"
                    LOG.error("%s: %s", record.get("pkg", "<unknown>"), failure)
                    return None, None, None, failure
            LOG.warning("%s request attempt %d failed: %s", record.get("pkg", "<unknown>"),
                        attempt + 1, error)
            time.sleep(2 ** attempt)
        except (HTTPError, URLError, TimeoutError, ValueError, KeyError, TypeError) as error:
            if attempt == retries:
                if is_timeout_error(error):
                    return None, None, None, f"Request timed out after {attempt + 1} attempts: {error}"
                raise
            LOG.warning("%s request attempt %d failed: %s", record.get("pkg", "<unknown>"), attempt + 1, error)
            time.sleep(2 ** attempt)


def classify_many(records, model, api_url, token, retries, workers=4, classify_fn=None,
                  timeout=DEFAULT_TIMEOUT, temperature=0, seed=None):
    """Classify with bounded concurrency, yielding results in input order."""
    if workers < 1:
        raise ValueError("workers must be at least one")
    classify_fn = classify_fn or classify_app
    sampling_options = {}
    if temperature != 0:
        sampling_options["temperature"] = temperature
    if seed is not None:
        sampling_options["seed"] = seed
    source = iter(records)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        pending = deque()
        for _ in range(workers):
            try:
                record = next(source)
            except StopIteration:
                break
            pending.append((record, executor.submit(classify_fn, record, model, api_url, token,
                                                    retries, timeout=timeout, **sampling_options)))
        while pending:
            record, future = pending.popleft()
            bucket, label, explanation, error = future.result()
            yield record, bucket, label, explanation, error
            try:
                next_record = next(source)
            except StopIteration:
                continue
            pending.append((next_record, executor.submit(classify_fn, next_record, model, api_url,
                                                         token, retries, timeout=timeout,
                                                         **sampling_options)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="sample JSONL file")
    parser.add_argument("-o", "--output", type=Path, help="classified JSONL output path")
    parser.add_argument("--model", default="gemma4:31b", help="Ollama model (default: gemma4:31b)")
    parser.add_argument("--temperature", type=float, default=0,
                        help="sampling temperature (default: 0)")
    parser.add_argument("--seed", type=int, help="sampling seed")
    parser.add_argument("--api-url", default=DEFAULT_API_URL, help="Ollama chat endpoint")
    parser.add_argument("--retries", type=int, default=2, help="retries per app (default: 2)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="seconds to wait per request (default: 60)")
    parser.add_argument("--workers", type=int, default=4, help="simultaneous requests (minimum 1; default 4)")
    parser.add_argument("--log-file", type=Path, help="log path (default: Expectation/work/logs/<output>.log)")
    args = parser.parse_args()

    try:
        token = load_gateway_token()
    except ValueError as error:
        parser.error(str(error))
    if args.retries < 0:
        parser.error("--retries must be zero or greater")
    if not math.isfinite(args.temperature) or args.temperature < 0:
        parser.error("--temperature must be a nonnegative finite number")
    if not 0 < args.timeout < float("inf"):
        parser.error("--timeout must be a positive finite number")
    if args.workers < 1:
        parser.error("--workers must be at least one")
    if not args.input.is_file():
        parser.error(f"input file does not exist: {args.input}")
    output = args.output or DATA / f"{args.input.stem}_expectation_buckets.jsonl"
    if output.resolve() == args.input.resolve():
        parser.error("input and output paths must differ")
    output.parent.mkdir(parents=True, exist_ok=True)
    log_path = configure_logging(output, args.log_file)
    LOG.info("Starting input=%s output=%s model=%s workers=%d", args.input, output, args.model, args.workers)

    count = 0
    unrated = 0
    try:
        with args.input.open("r", encoding="utf-8") as source, output.open("x", encoding="utf-8") as target:
            def records():
                for line_number, line in enumerate(source, start=1):
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        raise ValueError(f"line {line_number} is not a JSON object")
                    yield record

            for record, bucket, label, explanation, error in classify_many(
                records(), args.model, args.api_url, token, args.retries, args.workers,
                timeout=args.timeout, temperature=args.temperature, seed=args.seed
            ):
                record.pop("score", None)
                record["ai_bucket"] = bucket
                record["ai_label"] = label
                record["explanation"] = explanation
                if error:
                    record["expectation_error"] = error
                    unrated += 1
                target.write(json.dumps(record, ensure_ascii=False) + "\n")
                target.flush()
                count += 1
                if error:
                    LOG.warning("%d %s unrated: %s", count, record.get("pkg", "<unknown>"), error)
                else:
                    LOG.info("%d %s %s (%s)", count, record.get("pkg", "<unknown>"), bucket, label)
    except FileExistsError:
        LOG.error("Output already exists: %s", output)
        parser.exit(1, f"Error: output already exists: {output}\n")
    except (OSError, ValueError, KeyError, TypeError) as error:
        LOG.exception("Failed after %d classified rows", count)
        parser.exit(1, f"Error after {count} classified rows: {error}\nPartial output: {output}\n")
    LOG.info("Saved %d rows to %s; unrated=%d; log=%s", count, output, unrated, log_path)


if __name__ == "__main__":
    main()
