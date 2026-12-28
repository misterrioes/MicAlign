#!/usr/bin/env python3
"""Stream Android app metadata through configurable filters."""

import argparse
import json
import math
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


GENERATED_LEARNING_APP_PKG = re.compile(r"co\.[a-z0-9]+\.[a-z0-9]{5}", re.IGNORECASE)
PLAYSTORE_BASE_URL = "https://play.google.com/store/apps/details"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)
UNAVAILABLE_MARKERS = (
    "requested url was not found",
    "we're sorry, the requested url was not found",
    "this item isn't available",
    "this item is not available",
    "this app isn't available",
    "this app is not available",
    "not available in your country",
)
BLOCKED_MARKERS = (
    "our systems have detected unusual traffic",
    "unusual traffic from your computer network",
    "consent.google.com",
    "before you continue",
    "sorry/index",
    "captcha",
)
CACHE_MAX_AGE = timedelta(days=120)


def utc_now():
    return datetime.now(timezone.utc)


def numeric(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def has_permission_category(record, category):
    permissions = record.get("permissions")
    return isinstance(permissions, list) and any(
        isinstance(entry, dict) and entry.get("category") == category for entry in permissions
    )


def draws_over_other_apps(record):
    permissions = record.get("permissions")
    return isinstance(permissions, list) and any(
        isinstance(entry, dict)
        and isinstance(entry.get("permissions"), list)
        and "draw over other apps" in entry["permissions"]
        for entry in permissions
    )


def classify_playstore_response(pkg, url, status_code, text, final_url):
    lowered_text = text.lower()
    lowered_url = (final_url or url).lower()
    if status_code in (404, 410):
        return "unavailable", f"http_{status_code}"
    if status_code == 429:
        return "unknown", "rate_limited"
    if status_code >= 500:
        return "unknown", f"server_error_{status_code}"
    if status_code != 200:
        return "unknown", f"http_{status_code}"
    if any(marker in lowered_text or marker in lowered_url for marker in BLOCKED_MARKERS):
        return "unknown", "blocked_or_consent_page"
    if any(marker in lowered_text for marker in UNAVAILABLE_MARKERS):
        return "unavailable", "unavailable_message"
    if pkg.lower() in lowered_text or f"id={pkg.lower()}" in lowered_url:
        return "available", "listing_contains_package"
    return "unknown", "ambiguous_response"


def fetch_playstore(url, timeout):
    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept-Language": "en,en;q=0.9"})
    try:
        response = urlopen(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    with response:
        return response.status, response.read().decode("utf-8", errors="replace"), response.geturl()


class PlayStoreChecker:
    def __init__(
        self,
        cache_path,
        log_path,
        delay_seconds=1.0,
        timeout_seconds=20.0,
        max_retries=3,
        fetch=fetch_playstore,
        sleep=time.sleep,
        now=utc_now,
    ):
        self.cache_path = Path(cache_path)
        self.log_path = Path(log_path)
        self.delay_seconds = delay_seconds
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.fetch = fetch
        self.sleep = sleep
        self.now = now
        self.cache = {}
        self.cache_hits = 0
        self.live_checks = 0
        self._load_cache()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text("", encoding="utf-8")

    def _load_cache(self):
        if not self.cache_path.exists():
            return
        with self.cache_path.open("r", encoding="utf-8") as cache_file:
            for line in cache_file:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (
                    isinstance(record, dict)
                    and isinstance(record.get("pkg"), str)
                    and record.get("country") == "DE"
                    and record.get("language") == "en"
                    and record.get("status") in {"available", "unavailable", "unknown"}
                ):
                    self.cache[record["pkg"]] = record

    def _fresh(self, record):
        try:
            checked_at = datetime.fromisoformat(record["checked_at_utc"].replace("Z", "+00:00"))
            age = self.now() - checked_at
            return timedelta(0) <= age < CACHE_MAX_AGE
        except (KeyError, TypeError, ValueError):
            return False

    def _append(self, path, record):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as output_file:
            output_file.write(json.dumps(record, ensure_ascii=False) + "\n")

    def check(self, pkg):
        if not isinstance(pkg, str) or not pkg:
            record = self._result(pkg, "unknown", "missing_package", None, None)
            self._append(self.log_path, {**record, "cache_hit": False})
            return record

        cached = self.cache.get(pkg)
        if cached is not None and self._fresh(cached):
            self.cache_hits += 1
            self._append(self.log_path, {**cached, "cache_hit": True})
            return cached

        self.live_checks += 1
        record = self._check_live(pkg)
        self.cache[pkg] = record
        self._append(self.cache_path, record)
        self._append(self.log_path, {**record, "cache_hit": False})
        if self.delay_seconds:
            self.sleep(self.delay_seconds)
        return record

    def _result(self, pkg, status, reason, http_status, error):
        return {
            "pkg": pkg,
            "country": "DE",
            "language": "en",
            "status": status,
            "http_status": http_status,
            "url": f"{PLAYSTORE_BASE_URL}?{urlencode({'id': pkg or '', 'gl': 'DE', 'hl': 'en'})}",
            "checked_at_utc": self.now().isoformat().replace("+00:00", "Z"),
            "reason": reason,
            "error": error,
        }

    def _check_live(self, pkg):
        url = f"{PLAYSTORE_BASE_URL}?{urlencode({'id': pkg, 'gl': 'DE', 'hl': 'en'})}"
        for attempt in range(self.max_retries + 1):
            try:
                status_code, body, final_url = self.fetch(url, self.timeout_seconds)
                status, reason = classify_playstore_response(pkg, url, status_code, body, final_url)
                if reason == "rate_limited" or reason.startswith("server_error_"):
                    if attempt < self.max_retries:
                        self.sleep(2 ** attempt)
                        continue
                return self._result(pkg, status, reason, status_code, None)
            except Exception as exc:
                if attempt < self.max_retries:
                    self.sleep(2 ** attempt)
                    continue
                return self._result(pkg, "unknown", "request_error", None, str(exc))


def filter_file(input_path, output_path, args, checker=None):
    input_path = Path(input_path)
    output_path = Path(output_path)
    if not input_path.is_file():
        raise ValueError(f"Input file does not exist: {input_path}")
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Output path must differ from input path")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    counts = {key: 0 for key in (
        "input", "blank", "kept", "microphone", "target_sdk", "downloads",
        "available_in_de", "indian_duplicates", "free_only", "draw_over_other_apps",
        "playstore_unavailable", "playstore_unknown", "playstore_available",
    )}
    seen_generated = False
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=output_path.parent,
            prefix=f".{output_path.name}.", suffix=".tmp", delete=False,
        ) as output_file:
            temp_path = Path(output_file.name)
            with input_path.open("r", encoding="utf-8") as input_file:
                for line_number, line in enumerate(input_file, start=1):
                    if not line.strip():
                        counts["blank"] += 1
                        continue
                    counts["input"] += 1
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
                    if not isinstance(record, dict):
                        raise ValueError(f"Expected a JSON object on line {line_number}")

                    if args.microphone and not has_permission_category(record, "Microphone"):
                        counts["microphone"] += 1
                        continue
                    sdk = record.get("sdk")
                    target = sdk.get("target") if isinstance(sdk, dict) else None
                    if args.target_sdk and (not numeric(target) or target < 23):
                        counts["target_sdk"] += 1
                        continue
                    downloads = record.get("downloads")
                    if args.downloads and (not numeric(downloads) or downloads <= 100):
                        counts["downloads"] += 1
                        continue
                    if args.available_in_de and record.get("availableInDe") is not True:
                        counts["available_in_de"] += 1
                        continue
                    price = record.get("price")
                    amount = price.get("amount") if isinstance(price, dict) else None
                    if args.free_only and (not numeric(amount) or amount != 0):
                        counts["free_only"] += 1
                        continue
                    if args.draw_over_other_apps and not draws_over_other_apps(record):
                        counts["draw_over_other_apps"] += 1
                        continue
                    pkg = record.get("pkg")
                    if args.indian_duplicates and isinstance(pkg, str) and GENERATED_LEARNING_APP_PKG.fullmatch(pkg):
                        if seen_generated:
                            counts["indian_duplicates"] += 1
                            continue
                        seen_generated = True
                    if args.playstore:
                        if checker is None:
                            raise ValueError("Play Store checker is required when the filter is enabled")
                        status = checker.check(pkg)["status"]
                        if status == "unavailable":
                            counts["playstore_unavailable"] += 1
                            continue
                        counts[f"playstore_{status}"] += 1
                    output_file.write(line if line.endswith("\n") else line + "\n")
                    counts["kept"] += 1
        os.replace(temp_path, output_path)
    except BaseException:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise
    return counts


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Input metadata JSONL file")
    parser.add_argument("-o", "--output", type=Path, help="Default: <input-stem>_filtered.jsonl beside input")
    for flag, label in (
        ("microphone", "require the Microphone permission category"),
        ("target-sdk", "require sdk.target >= 23"),
        ("downloads", "require downloads > 100"),
        ("available-in-de", "require availableInDe == true"),
        ("indian-duplicates", "remove later generated Indian learning apps"),
        ("playstore", "remove apps confirmed unavailable on Google Play"),
    ):
        parser.add_argument(f"--{flag}", action=argparse.BooleanOptionalAction, default=True, help=label)
    parser.add_argument("--free-only", action="store_true", help="Require price.amount == 0")
    parser.add_argument("--draw-over-other-apps", action="store_true", help="Require the draw over other apps permission")
    parser.add_argument("--cache", type=Path, help="Play Store JSONL cache (default: <output>.playstore_cache.jsonl)")
    parser.add_argument("--availability-log", type=Path, help="Current run's Play Store JSONL log")
    parser.add_argument("--delay-seconds", type=float, default=1.0, help="Delay after each live check (default: 1)")
    parser.add_argument("--timeout-seconds", type=float, default=20.0, help="Request timeout (default: 20)")
    parser.add_argument("--max-retries", type=int, default=3, help="Retries for rate limits and errors (default: 3)")
    args = parser.parse_args(argv)
    if args.delay_seconds < 0 or args.timeout_seconds <= 0 or args.max_retries < 0:
        parser.error("delay and retries must be nonnegative; timeout must be positive")
    return args


def main(argv=None):
    args = parse_args(argv)
    output_path = args.output or args.input.with_name(f"{args.input.stem}_filtered{args.input.suffix}")
    cache_path = args.cache or Path(str(output_path) + ".playstore_cache.jsonl")
    log_path = args.availability_log or Path(str(output_path) + ".playstore_log.jsonl")
    if not args.input.is_file():
        raise ValueError(f"Input file does not exist: {args.input}")
    if args.input.resolve() == output_path.resolve():
        raise ValueError("Output path must differ from input path")
    if args.playstore:
        paths = [args.input.resolve(), output_path.resolve(), cache_path.resolve(), log_path.resolve()]
        if len(paths) != len(set(paths)):
            raise ValueError("Input, output, cache, and availability log paths must differ")
        checker = PlayStoreChecker(
            cache_path, log_path, args.delay_seconds, args.timeout_seconds, args.max_retries
        )
    else:
        checker = None
    counts = filter_file(args.input, output_path, args, checker)
    for label, value in counts.items():
        print(f"{label}: {value}")
    if checker:
        print(f"playstore_cache_hits: {checker.cache_hits}")
        print(f"playstore_live_checks: {checker.live_checks}")
        print(f"cache: {cache_path}")
        print(f"availability_log: {log_path}")
    print(f"output: {output_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
