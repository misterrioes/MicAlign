"""Offline tests for MicAlign Observation selection and merge."""

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "Observation"))
from run_common import read_jsonl, write_jsonl
import batchPipeline as batch
import nativeAnalysis as native
from downloadAPKS import DEFAULT_APKEEP, DEFAULT_APKEEP_INI, DEFAULT_APK_DIRECTORY, DEFAULT_INPUT
from scanFunctionReferences import DEFAULT_FUNCTIONS

spec = importlib.util.spec_from_file_location("micalign_observation", ROOT / "Observation" / "run.py")
observation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observation)


def observed(row):
    return {**row, "status": "ok", "observation_status": "ok",
            "static_microphone_evidence": 1, "native_audio_evidence": None,
            "native_analysis_status": "skipped_java_evidence", "cleanup_status": "ok"}


class ObservationRunTests(unittest.TestCase):
    def test_default_assets_are_inside_micalign(self):
        for path in (DEFAULT_INPUT, DEFAULT_APK_DIRECTORY, DEFAULT_APKEEP,
                     DEFAULT_APKEEP_INI, DEFAULT_FUNCTIONS, batch.DEFAULT_OUTPUT):
            self.assertTrue(path.resolve().is_relative_to(ROOT.resolve()), path)
        self.assertTrue(DEFAULT_APKEEP.is_file())
        self.assertTrue(DEFAULT_FUNCTIONS.is_file())

    def test_native_scanner_uses_installed_binutils(self):
        matches = native.elf_matches(DEFAULT_APKEEP)
        self.assertIsInstance(matches, list)
        self.assertTrue(all("indicator" in match for match in matches))

    def test_exact_dual_zero_and_full_merge(self):
        rows = [{"pkg": "yes.app", "expectation_value": 0, "declaration_value": 0},
                {"pkg": "expect.app", "expectation_value": 0.5, "declaration_value": 0},
                {"pkg": "declare.app", "expectation_value": 0, "declaration_value": 0.5},
                {"pkg": "unknown.app", "expectation_value": 0, "declaration_value": None}]
        self.assertEqual([r["pkg"] for r in rows if observation.eligible(r)], ["yes.app"])
        self.assertFalse(observation.eligible({"expectation_value": False, "declaration_value": 0}))
        merged = observation.merge_results(rows, [observed(rows[0])])
        self.assertEqual([r["pkg"] for r in merged], [r["pkg"] for r in rows])
        self.assertEqual(merged[0]["observation_status"], "ok")
        self.assertTrue(all(r["observation_status"] == "skipped" for r in merged[1:]))
        self.assertTrue(all(r["static_microphone_evidence"] is None for r in merged[1:]))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            observation.merge_results(rows, [])
        with self.assertRaisesRegex(ValueError, "differs"):
            observation.merge_results(rows, [observed({**rows[0], "pkg": "other.app"})])

    def test_failed_and_store_404_results_remain_in_full_output(self):
        rows = [{"pkg": "failed.app", "expectation_value": 0, "declaration_value": 0},
                {"pkg": "missing.app", "expectation_value": 0, "declaration_value": 0}]
        failed = {**rows[0], "status": "download_error", "observation_status": "failed",
                  "static_microphone_evidence": None, "native_audio_evidence": None,
                  "native_analysis_status": "skipped_java_scan", "cleanup_status": "ok"}
        missing = {**rows[1], "status": "store_listing_404", "observation_status": "skipped",
                   "static_microphone_evidence": None, "native_audio_evidence": None,
                   "native_analysis_status": None}
        result = observation.merge_results(rows, [failed, missing])
        self.assertEqual([r["observation_status"] for r in result], ["failed", "skipped"])
        self.assertEqual(result[1]["status"], "store_listing_404")

    def test_runner_passes_only_selected_rows_to_batch(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "declaration.jsonl"
            output = base / "full.jsonl"
            rows = [{"pkg": "yes.app", "expectation_value": 0, "declaration_value": 0},
                    {"pkg": "skip.app", "expectation_value": 1, "declaration_value": None},
                    {"pkg": "also.app", "expectation_value": 0.0, "declaration_value": 0.0}]
            write_jsonl(source, rows)
            seen = []

            def fake_batch(selected_path, batch_output, **kwargs):
                selected = read_jsonl(selected_path)
                seen.extend(r["pkg"] for r in selected)
                write_jsonl(batch_output, [observed(r) for r in selected])
                return {"total": len(selected), "successful": len(selected), "failed": 0, "skipped": 0}

            with patch.object(observation, "WORK", base / "work"), \
                 patch.object(observation, "DATA", base / "data"), \
                 patch.object(observation, "stage_input", return_value=source), \
                 patch.object(observation, "stage_output", return_value=output), \
                 patch.object(observation, "record_stage") as record, \
                 patch.object(observation, "configure_logging"), \
                 patch.object(batch, "run", fake_batch), \
                 patch.object(sys, "argv", ["run.py", "--mode", "pipeline"]):
                observation.main()
            self.assertEqual(seen, ["yes.app", "also.app"])
            result = read_jsonl(output)
            self.assertEqual(len(result), 3)
            self.assertEqual(result[1]["observation_status"], "skipped")
            self.assertEqual(len(read_jsonl(base / "work/selected_input.jsonl")), 2)
            record.assert_called_once_with("observation", output)

    def test_changed_input_has_new_batch_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "declaration.jsonl"
            source.write_text('{"pkg":"a.app","declaration_value":0}\n')
            first = observation.input_tag(source)
            source.write_text('{"pkg":"a.app","declaration_value":0.5}\n')
            self.assertNotEqual(first, observation.input_tag(source))

    def test_prepare_only_writes_selection_without_starting_batch(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "declaration.jsonl"
            full = base / "full.jsonl"
            write_jsonl(source, [{"pkg": "yes.app", "expectation_value": 0,
                                  "declaration_value": 0}])
            with patch.object(observation, "WORK", base / "work"), \
                 patch.object(observation, "stage_input", return_value=source), \
                 patch.object(observation, "stage_output", return_value=full), \
                 patch.object(batch, "run") as run_batch, \
                 patch.object(observation, "record_stage") as record, \
                 patch.object(sys, "argv", ["run.py", "--mode", "pipeline", "--prepare-only"]):
                observation.main()
            self.assertEqual(len(read_jsonl(base / "work/selected_input.jsonl")), 1)
            self.assertFalse(full.exists())
            run_batch.assert_not_called()
            record.assert_not_called()

    def test_jni_rerun_uses_recorded_declaration_input(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            data = base / "data"
            data.mkdir()
            full = data / "observation.jsonl"
            declaration = data / "declaration.jsonl"
            (data / "run_manifest.json").write_text(json.dumps({
                "observation": str(full), "declaration": str(declaration)}))
            with patch.object(observation, "BASE", base / "Observation"):
                self.assertEqual(observation.original_input(full), declaration)

    def test_analysis_is_default_and_processes_every_row(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "declaration.jsonl"
            output = base / "full.jsonl"
            rows = [{"pkg": "yes.app", "expectation_value": 0, "declaration_value": 0},
                    {"pkg": "other.app", "expectation_value": 1, "declaration_value": None}]
            write_jsonl(source, rows)

            def fake_batch(batch_input, batch_output, **kwargs):
                self.assertEqual(batch_input, source)
                self.assertEqual(batch_output, output)
                write_jsonl(batch_output, [observed(row) for row in rows])
                return {"total": 2, "successful": 2, "failed": 0, "skipped": 0}

            with patch.object(observation, "WORK", base / "work"), \
                 patch.object(observation, "stage_input", return_value=source), \
                 patch.object(observation, "stage_output", return_value=output), \
                 patch.object(observation, "record_stage") as record, \
                 patch.object(observation, "configure_logging"), \
                 patch.object(batch, "run", fake_batch):
                observation.main([])
            self.assertEqual(read_jsonl(output), [observed(row) for row in rows])
            self.assertEqual(len(read_jsonl(base / "work/selected_input.jsonl")), 2)
            record.assert_called_once_with("observation", output)

    def test_jni_rerun_resolves_relative_manifest_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            data = base / "data"
            data.mkdir()
            full = data / "observation.jsonl"
            declaration = data / "declaration.jsonl"
            (data / "run_manifest.json").write_text(json.dumps({
                "observation": "data/observation.jsonl", "declaration": "data/declaration.jsonl"}))
            with patch.object(observation, "BASE", base / "Observation"), \
                 patch.object(observation, "resolve_manifest_ref", side_effect=lambda value: base / value):
                self.assertEqual(observation.observation_path(), full)
                self.assertEqual(observation.original_input(full), declaration)

    def test_jni_rerun_dry_run_does_not_write_or_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "declaration.jsonl"
            previous = base / "observation.jsonl"
            output = base / "observation_jni_rerun.jsonl"
            write_jsonl(source, [{"pkg": "old.native"}])
            write_jsonl(previous, [{"pkg": "old.native", "native_analysis_status": "ok"}])
            with patch.object(batch, "run") as run_batch:
                result = observation.main([
                    "rerun-native-jni", "--observations", str(previous),
                    "--input", str(source), "--output", str(output), "--dry-run",
                ])
            self.assertEqual(result, 0)
            self.assertFalse(output.exists())
            run_batch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
