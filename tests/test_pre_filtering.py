import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "PreFiltering"))
from filter_apps import PlayStoreChecker, filter_file, parse_args


def app(pkg="com.example.app", target=23, downloads=101, germany=True, price=0, overlay=False):
    permissions = [{"category": "Microphone", "permissions": ["record audio"]}]
    if overlay:
        permissions.append({"category": "Other", "permissions": ["draw over other apps"]})
    return {
        "pkg": pkg,
        "sdk": {"target": target},
        "downloads": downloads,
        "availableInDe": germany,
        "price": {"amount": price},
        "permissions": permissions,
    }


class FilterAppsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.input = self.root / "input.jsonl"
        self.output = self.root / "output.jsonl"
        self.cache = self.root / "cache.jsonl"
        self.log = self.root / "log.jsonl"

    def write_rows(self, rows):
        self.input.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def rows(self):
        return [json.loads(line) for line in self.output.read_text(encoding="utf-8").splitlines()]

    def args(self, *options):
        return parse_args([str(self.input), "--no-playstore", *options])

    def checker(self, responses, now=None, retries=0):
        calls = []

        def fetch(url, timeout):
            calls.append((url, timeout))
            result = responses.pop(0)
            if isinstance(result, Exception):
                raise result
            return result

        checker = PlayStoreChecker(
            self.cache, self.log, delay_seconds=0, max_retries=retries,
            fetch=fetch, sleep=lambda seconds: None,
            now=lambda: now or datetime(2026, 10, 4, tzinfo=timezone.utc),
        )
        return checker, calls

    def test_default_filter_boundaries_and_preserves_original_record(self):
        good = app()
        original = json.dumps(good, separators=(",", ":")) + "\n"
        rows = [app(pkg="no.mic"), app(pkg="old.sdk", target=22),
                app(pkg="low.downloads", downloads=100), app(pkg="other.country", germany=False)]
        rows[0]["permissions"] = []
        self.input.write_text("".join(json.dumps(row) + "\n" for row in rows) + original, encoding="utf-8")

        counts = filter_file(self.input, self.output, self.args())

        self.assertEqual(self.output.read_text(encoding="utf-8"), original)
        self.assertEqual(counts["kept"], 1)
        for key in ("microphone", "target_sdk", "downloads", "available_in_de"):
            self.assertEqual(counts[key], 1)

    def test_each_default_step_can_be_disabled(self):
        rows = [app(pkg="no.mic"), app(pkg="old.sdk", target=None),
                app(pkg="low.downloads", downloads=None), app(pkg="other.country", germany=None)]
        rows[0]["permissions"] = []
        self.write_rows(rows)

        args = self.args("--no-microphone", "--no-target-sdk", "--no-downloads", "--no-available-in-de")
        counts = filter_file(self.input, self.output, args)

        self.assertEqual(counts["kept"], 4)

    def test_generated_package_rule_and_switch(self):
        rows = [app(pkg="co.alpha.abc12"), app(pkg="co.beta.def34"), app(pkg="co.alpha.longer")]
        self.write_rows(rows)
        counts = filter_file(self.input, self.output, self.args())
        self.assertEqual([row["pkg"] for row in self.rows()], ["co.alpha.abc12", "co.alpha.longer"])
        self.assertEqual(counts["indian_duplicates"], 1)

        filter_file(self.input, self.output, self.args("--no-indian-duplicates"))
        self.assertEqual(len(self.rows()), 3)

    def test_optional_filters(self):
        self.write_rows([app(pkg="free.overlay", overlay=True), app(pkg="paid.overlay", price=2, overlay=True),
                         app(pkg="free.nooverlay")])
        counts = filter_file(self.input, self.output, self.args("--free-only", "--draw-over-other-apps"))
        self.assertEqual([row["pkg"] for row in self.rows()], ["free.overlay"])
        self.assertEqual(counts["free_only"], 1)
        self.assertEqual(counts["draw_over_other_apps"], 1)

    def test_playstore_keeps_unknown_and_removes_unavailable(self):
        self.write_rows([app(pkg="com.example.ok"), app(pkg="com.example.gone"), app(pkg="com.example.blocked")])
        checker, calls = self.checker([
            (200, "com.example.ok app listing", "https://play.google.com/store/apps/details?id=com.example.ok"),
            (404, "", "https://play.google.com/store/apps/details?id=com.example.gone"),
            (200, "Our systems have detected unusual traffic", "https://play.google.com/store/apps/details?id=com.example.blocked"),
        ])
        args = parse_args([str(self.input)])
        counts = filter_file(self.input, self.output, args, checker)
        self.assertEqual([row["pkg"] for row in self.rows()], ["com.example.ok", "com.example.blocked"])
        self.assertEqual(counts["playstore_unavailable"], 1)
        self.assertEqual(counts["playstore_unknown"], 1)
        self.assertEqual(len(calls), 3)

    def test_cache_rechecks_at_120_days_and_reuses_recent_result(self):
        now = datetime(2026, 10, 4, tzinfo=timezone.utc)
        old = {"pkg": "com.example.old", "country": "DE", "language": "en", "status": "unavailable",
               "checked_at_utc": (now - timedelta(days=120)).isoformat()}
        recent = {"pkg": "com.example.recent", "country": "DE", "language": "en", "status": "available",
                  "checked_at_utc": (now - timedelta(days=119, hours=23)).isoformat()}
        self.cache.write_text(json.dumps(old) + "\n" + json.dumps(recent) + "\n", encoding="utf-8")
        checker, calls = self.checker([
            (200, "com.example.old listing", "https://play.google.com/store/apps/details?id=com.example.old")
        ], now=now)

        self.assertEqual(checker.check("com.example.recent")["status"], "available")
        self.assertEqual(checker.check("com.example.old")["status"], "available")
        self.assertEqual(checker.cache_hits, 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(self.cache.read_text(encoding="utf-8").splitlines()), 3)

    def test_retry_then_unknown_on_request_error(self):
        checker, calls = self.checker([RuntimeError("offline"), RuntimeError("offline")], retries=1)
        self.assertEqual(checker.check("com.example.error")["status"], "unknown")
        self.assertEqual(len(calls), 2)

    def test_malformed_row_does_not_replace_output(self):
        self.input.write_text(json.dumps(app()) + "\n{bad json}\n", encoding="utf-8")
        self.output.write_text("previous output\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "line 2"):
            filter_file(self.input, self.output, self.args())
        self.assertEqual(self.output.read_text(encoding="utf-8"), "previous output\n")
        self.assertEqual(list(self.root.glob(".output.jsonl.*.tmp")), [])

    def test_input_and_output_must_differ(self):
        self.write_rows([app()])
        with self.assertRaisesRegex(ValueError, "must differ"):
            filter_file(self.input, self.input, self.args())


if __name__ == "__main__":
    unittest.main()
