"""Offline checks for the unified Declaration runner."""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / "Declaration"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(STAGE))
import run_common
import minimal_policy_crawler as crawler
import privacy_policy_analysis as policy

spec = importlib.util.spec_from_file_location("micalign_declaration", STAGE / "run.py")
declaration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(declaration)


class DeclarationRunTests(unittest.TestCase):
    def run_offline(self, base: Path, source: Path, options: list[str], calls: list):
        data = base / "data"
        manifest = data / "run_manifest.json"

        def fake_crawl(selected_path, work, crawl_output, **kwargs):
            selected = run_common.read_jsonl(selected_path)
            calls.append(("crawl", [row["pkg"] for row in selected], work, kwargs))
            run_common.write_jsonl(crawl_output, selected)

        def fake_policy(crawl_output, policies_dir, analyzed_output, **kwargs):
            crawled = run_common.read_jsonl(crawl_output)
            calls.append(("policy", [row["pkg"] for row in crawled], policies_dir, kwargs))
            run_common.write_jsonl(analyzed_output, [
                {**row, policy.LABEL_KEY: "declared", policy.RANGE_KEY: policy.BUCKETS["declared"],
                 policy.EXPLANATION_KEY: "fixture", policy.EVIDENCE_KEY: "audio"}
                for row in crawled
            ])

        with ExitStack() as stack:
            stack.enter_context(patch.object(declaration, "DATA", data))
            stack.enter_context(patch.object(declaration, "WORK_ROOT", base / "work"))
            stack.enter_context(patch.object(run_common, "DATA", data))
            stack.enter_context(patch.object(run_common, "MANIFEST", manifest))
            stack.enter_context(patch.object(declaration, "load_gateway_token", return_value="fixture"))
            stack.enter_context(patch.object(crawler, "run", fake_crawl))
            stack.enter_context(patch.object(crawler, "read_latest_results", return_value={}))
            stack.enter_context(patch.object(policy, "run", fake_policy))
            stack.enter_context(patch.dict(os.environ, {}, clear=False))
            stack.enter_context(redirect_stdout(StringIO()))
            declaration.main(["--input", str(source), *options])
            state = json.loads(manifest.read_text())
            return run_common.read_jsonl(Path(state["declaration"])), state

    def test_analysis_is_default_and_pipeline_selects_only_numeric_zero(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "expectation.jsonl"
            rows = [{"pkg": "app.zero", "expectation_value": 0},
                    {"pkg": "app.middle", "expectation_value": 0.5},
                    {"pkg": "app.high", "expectation_value": 1},
                    {"pkg": "app.missing", "expectation_value": None},
                    {"pkg": "app.bool", "expectation_value": False}]
            run_common.write_jsonl(source, rows)
            calls = []
            analysis, first = self.run_offline(base, source, [], calls)
            self.assertEqual([row["pkg"] for row in analysis], [row["pkg"] for row in rows])
            self.assertEqual([row["declaration_value"] for row in analysis], [1] * len(rows))
            self.assertEqual(calls[0][:2], ("crawl", [row["pkg"] for row in rows]))
            self.assertEqual(calls[1][:2], ("policy", [row["pkg"] for row in rows]))

            pipeline, second = self.run_offline(base, source, ["--mode", "pipeline"], calls)
            self.assertEqual([row["pkg"] for row in pipeline], [row["pkg"] for row in rows])
            self.assertEqual([row["declaration_status"] for row in pipeline],
                             ["classified", "skipped", "skipped", "skipped", "skipped"])
            self.assertEqual([row["declaration_value"] for row in pipeline],
                             [1, None, None, None, None])
            self.assertEqual(calls[2][:2], ("crawl", ["app.zero"]))
            self.assertEqual(calls[3][:2], ("policy", ["app.zero"]))
            self.assertNotEqual(first["declaration"], second["declaration"])
            self.assertNotEqual(calls[0][2], calls[2][2])
            self.assertIn("analysis-", first["declaration"])
            self.assertIn("pipeline-", second["declaration"])

    def test_policy_fallback_unknown_and_pipeline_skip(self):
        rows = [{"pkg": "app.unavailable", "expectation_value": 0},
                {"pkg": "app.store", "expectation_value": 1},
                {"pkg": "app.notselected", "expectation_value": None}]
        failures = {"app.unavailable": {"stage": "policy", "status": "failed", "error": "timeout"},
                    "app.store": {"stage": "store", "status": "failed", "error": "404"}}
        analysis = declaration.merge_results(rows, {}, failures, "gemma4:31b", None, policy,
                                             "analysis")
        self.assertEqual([row["declaration_status"] for row in analysis],
                         ["classified", "unknown", "unknown"])
        self.assertEqual([row["declaration_value"] for row in analysis], [0, None, None])
        self.assertEqual(analysis[0]["declaration_error"], "timeout")
        self.assertIn("fallback", analysis[0][policy.EXPLANATION_KEY].lower())
        pipeline = declaration.merge_results(rows, {}, failures, "gemma4:31b", None, policy,
                                             "pipeline")
        self.assertEqual([row["declaration_status"] for row in pipeline],
                         ["classified", "skipped", "skipped"])
        self.assertIsNone(pipeline[1]["declaration_value"])

    def test_pipeline_with_no_zero_rows_skips_crawl_and_rating(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "expectation.jsonl"
            run_common.write_jsonl(source, [{"pkg": "app.high", "expectation_value": 1}])
            calls = []
            results, state = self.run_offline(base, source, ["--mode", "pipeline"], calls)
            self.assertEqual(calls, [])
            self.assertEqual(results[0]["declaration_status"], "skipped")
            self.assertIsNone(results[0]["declaration_value"])
            self.assertTrue(Path(state["declaration"]).is_file())

    def test_rating_only_retry_reuses_crawl_and_model_options(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "expectation.jsonl"
            run_common.write_jsonl(source, [{"pkg": "app.zero", "expectation_value": 0}])
            calls = []
            self.run_offline(base, source, ["--mode", "pipeline"], calls)
            self.run_offline(base, source, ["--mode", "pipeline", "--retry-declAnaOnly",
                                            "--retry-model", "qwen3.8-flash-next",
                                            "--processes", "2", "--APITimeout", "300",
                                            "--chunk-size", "8000", "--stream"], calls)
            self.run_offline(base, source, ["--mode", "pipeline", "--retry-failed",
                                            "--force-crawl", "--no-browser"], calls)
            self.assertEqual([call[0] for call in calls],
                             ["crawl", "policy", "policy", "crawl", "policy"])
            self.assertFalse(calls[1][3]["retry_failed"])
            self.assertEqual(calls[1][3]["timeout"], 120)
            self.assertEqual(calls[1][3]["chunk_size"], 20_000)
            self.assertFalse(calls[1][3]["stream"])
            self.assertTrue(calls[2][3]["retry_failed"])
            self.assertEqual(calls[2][3]["timeout"], 300)
            self.assertEqual(calls[2][3]["chunk_size"], 8_000)
            self.assertTrue(calls[2][3]["stream"])
            self.assertEqual(calls[2][3]["retry_model"], "qwen3.8-flash-next")
            self.assertEqual(calls[2][3]["processes"], 2)
            self.assertTrue(calls[3][3]["retry_failed"])
            self.assertTrue(calls[3][3]["force"])
            self.assertFalse(calls[3][3]["browser"])
            self.assertTrue(calls[4][3]["retry_failed"])

    def test_changed_input_uses_new_checkpoint_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "expectation.jsonl"
            run_common.write_jsonl(source, [{"pkg": "app.zero", "expectation_value": 0}])
            calls = []
            _, first = self.run_offline(base, source, ["--mode", "pipeline"], calls)
            run_common.write_jsonl(source, [{"pkg": "app.zero", "expectation_value": 1}])
            _, second = self.run_offline(base, source, ["--mode", "analysis"], calls)
            self.assertNotEqual(first["declaration"], second["declaration"])
            self.assertNotEqual(calls[0][2], calls[2][2])


if __name__ == "__main__":
    unittest.main()
