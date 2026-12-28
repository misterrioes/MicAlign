"""Offline checks for Sampling and its manifest handoff."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run_common
from Sampling import run as sampling_run
from Sampling.sample_jsonl import sample_jsonl


class SamplingTests(unittest.TestCase):
    def test_local_manifest_paths_are_relative(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            data = base / "data"
            sample = data / "sample.jsonl"
            data.mkdir()
            sample.write_text('{"pkg":"app.one"}\n')
            manifest = data / "run_manifest.json"
            with patch.object(run_common, "ROOT", base), \
                 patch.object(run_common, "DATA", data), \
                 patch.object(run_common, "MANIFEST", manifest):
                run_common.record_stage("sampling", sample)
                self.assertEqual(json.loads(manifest.read_text())["sampling"], "data/sample.jsonl")
                self.assertEqual(run_common.stage_input("expectation", None), sample)

    def test_reproducible_sample_preserves_original_lines_and_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "input.jsonl"
            lines = [json.dumps({"pkg": f"app.{index}"}, separators=(",", ":")) + "\n"
                     for index in range(25)]
            source.write_bytes(("\n" + "".join(lines)).encode())
            first, second = base / "first.jsonl", base / "second.jsonl"
            self.assertEqual(sample_jsonl(source, first, 7, 43), 25)
            sample_jsonl(source, second, 7, 43)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            chosen = first.read_text().splitlines(keepends=True)
            self.assertEqual(len(chosen), 7)
            self.assertEqual(len(set(chosen)), 7)
            self.assertEqual(chosen, [line for line in lines if line in chosen])

    def test_run_uses_input_override_and_records_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "alternate.jsonl"
            source.write_text("".join(json.dumps({"pkg": f"app.{i}"}) + "\n" for i in range(8)))
            data = base / "data"
            manifest = data / "run_manifest.json"
            data.mkdir()
            manifest.write_text(json.dumps({
                "sampling": "old.jsonl", "expectation_models": {"gemma4:31b": "old.jsonl"},
                "expectation": "old.jsonl", "declaration": "old.jsonl",
                "observation": "old.jsonl", "observation_batch": "old.jsonl",
                "dynamic": "old.jsonl", "declaration_with_value": "old.jsonl",
            }))
            with patch.object(sampling_run, "DATA", data), \
                 patch.object(run_common, "DATA", data), \
                 patch.object(run_common, "MANIFEST", manifest):
                sampling_run.main(["--input", str(source), "--size", "3", "--seed", "7"])
                alternate = data / "other" / "cohort.jsonl"
                sampling_run.main(["--input", str(source), "--output", str(alternate),
                                   "--size", "2", "--seed", "8"])
            output = data / "sample_random_n3_seed7.jsonl"
            self.assertEqual(len(output.read_text().splitlines()), 3)
            self.assertEqual(len(alternate.read_text().splitlines()), 2)
            self.assertEqual(json.loads(manifest.read_text()), {"sampling": str(alternate.resolve())})

    def test_rejects_bad_size_and_existing_or_same_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "input.jsonl"
            source.write_text('{"pkg":"app.one"}\n')
            output = base / "output.jsonl"
            with self.assertRaisesRegex(ValueError, "at least 1"):
                sample_jsonl(source, output, 0, 42)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                sample_jsonl(source, output, 2, 42)
            self.assertFalse(output.exists())
            with self.assertRaisesRegex(ValueError, "must differ"):
                sample_jsonl(source, source, 1, 42)
            output.write_text("keep this\n")
            with self.assertRaises(FileExistsError):
                sample_jsonl(source, output, 1, 42)
            self.assertEqual(output.read_text(), "keep this\n")


if __name__ == "__main__":
    unittest.main()
