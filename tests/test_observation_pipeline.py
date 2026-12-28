"""Offline checks for the single-app pipeline and ordered batch coordinator."""

import json
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "Observation"))

import batchPipeline as batch
import downloadAPKS as download
import nativeAnalysis as native
import pipeline
import scanFunctionReferences as scan

spec = importlib.util.spec_from_file_location("micalign_observation_pipeline_test", ROOT / "Observation" / "run.py")
observation_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observation_run)


def observation(package, *, ok=True):
    return {"pkg": package, "status": "ok" if ok else "download_error",
            "static_microphone_evidence": 1 if ok else None,
            "native_audio_evidence": None,
            "native_analysis_status": "skipped_java_evidence" if ok else "skipped_java_scan",
            "cleanup_status": "ok", "observation_status": "ok" if ok else "failed"}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.apks = self.root / "apks"
        self.apks.mkdir()
        self.sample = {"pkg": "example.app", "version": "1", "label": "Example"}
        self.artifact = self.apks / "example.app.apk"

    def test_static_positive_skips_native_and_deletes_existing_apk(self):
        self.artifact.write_bytes(b"existing")
        with patch.object(pipeline, "download_one", return_value={"pkg": "example.app", "status": "ok", "artifact": str(self.artifact), "artifact_sha256": "hash", "artifact_source": "local"}), \
             patch.object(pipeline, "load_catalog", return_value=([], 1)), \
             patch.object(pipeline, "scan_one", return_value={"pkg": "example.app", "status": "ok", "static_microphone_evidence": 1}), \
             patch.object(pipeline, "native_one") as native_step:
            row = pipeline.run_one("example.app", self.sample, self.apks, stage_directory=self.root / "stages")
        native_step.assert_not_called()
        self.assertEqual(row["observation_status"], "ok")
        self.assertEqual(row["native_analysis_status"], "skipped_java_evidence")
        self.assertFalse(self.artifact.exists())
        self.assertEqual(json.loads((self.root / "stages/scan.json").read_text())["pkg"], "example.app")

    def test_zero_evidence_calls_native_and_cleans_both_artifacts(self):
        self.artifact.write_bytes(b"base")
        split = self.apks / "example.app.xapk"
        def fake_native(scan, directory, **kwargs):
            split.write_bytes(b"bundle")
            return {**scan, "native_audio_evidence": 0, "native_analysis_status": "no_native_libraries",
                    "native_artifact": str(split)}
        with patch.object(pipeline, "download_one", return_value={"pkg": "example.app", "status": "ok"}), \
             patch.object(pipeline, "load_catalog", return_value=([], 1)), \
             patch.object(pipeline, "scan_one", return_value={"pkg": "example.app", "status": "ok", "static_microphone_evidence": 0}), \
             patch.object(pipeline, "native_one", side_effect=fake_native) as native_step:
            row = pipeline.run_one("example.app", self.sample, self.apks, stage_directory=self.root / "stages")
        native_step.assert_called_once()
        self.assertEqual(native_step.call_args.kwargs["specs"], [])
        self.assertEqual(row["observation_status"], "ok")
        self.assertFalse(self.artifact.exists())
        self.assertFalse(split.exists())
        self.assertEqual(len(row["cleanup_deleted"]), 2)

    def test_download_failure_skips_scans_and_is_terminal(self):
        self.artifact.write_bytes(b"old")
        with patch.object(pipeline, "download_one", return_value={"pkg": "example.app", "status": "download_error", "error": "unavailable"}), \
             patch.object(pipeline, "load_catalog", return_value=([], 1)), \
             patch.object(pipeline, "scan_one") as scan_step, patch.object(pipeline, "native_one") as native_step:
            row = pipeline.run_one("example.app", self.sample, self.apks, stage_directory=self.root / "stages")
        scan_step.assert_not_called()
        native_step.assert_not_called()
        self.assertEqual(row["observation_status"], "failed")
        self.assertEqual(row["cleanup_status"], "ok")
        self.assertFalse(self.artifact.exists())

    def test_single_app_preflight_keeps_existing_apk(self):
        self.artifact.write_bytes(b"keep")
        output = self.root / "result.json"
        args = ["pipeline.py", "example.app", "--output", str(output),
                "--log-file", str(self.root / "pipeline.log")]
        with patch.object(sys, "argv", args), \
             patch.object(pipeline, "require_scanner_dependencies", side_effect=RuntimeError("missing loguru")):
            self.assertEqual(pipeline.main(), 1)
        self.assertTrue(self.artifact.exists())
        self.assertFalse(output.exists())

    def test_cleanup_does_not_delete_other_package_with_underscore(self):
        other = self.apks / "example.app_other.apk"
        other.write_bytes(b"other app")
        self.artifact.write_bytes(b"this app")
        cleanup = pipeline.cleanup_package("example.app", self.apks)
        self.assertEqual(cleanup["cleanup_status"], "ok")
        self.assertFalse(self.artifact.exists())
        self.assertTrue(other.exists())
        self.assertIsNone(download.local_artifact("example.app", self.apks))

    def test_scan_checks_hash_and_package(self):
        self.artifact.write_bytes(b"fixture")
        downloaded = {"pkg": "example.app", "status": "ok", "artifact": str(self.artifact),
                      "artifact_source": "local", "artifact_sha256": "wrong"}
        with patch.object(scan, "scan_apk") as scanner:
            result = scan.scan_one(self.sample, downloaded, [], 1, scanner=scanner)
        scanner.assert_not_called()
        self.assertEqual(result["status"], "scan_error")
        downloaded["artifact_sha256"] = scan.artifact_sha256(self.artifact)
        result = scan.scan_one(self.sample, downloaded, [], 1,
                               scanner=lambda *_: {"package": "other.app"})
        self.assertEqual(result["status"], "scan_error")
        self.assertIsNone(result["static_microphone_evidence"])

    def test_native_temporary_libraries_removed(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("lib/arm64-v8a/libquiet.so", b"\x7fELFfake")
        row = {"pkg": "example.app", "status": "ok", "static_microphone_evidence": 0,
               "artifact": str(self.artifact), "artifact_sha256": native.artifact_sha256(self.artifact)}
        visited = []
        def fake_matches(path):
            visited.append(path)
            self.assertTrue(path.exists())
            return []
        with patch.object(native, "elf_matches", side_effect=fake_matches):
            result = native.native_one(row, self.apks, allow_download=False, version_reader=lambda _: "1")
        self.assertEqual(result["native_analysis_status"], "ok")
        self.assertEqual(result["native_audio_evidence"], 0)
        self.assertTrue(visited)
        self.assertFalse(visited[0].exists())

    def test_jni_candidates_require_class_and_method_in_one_library(self):
        spec = scan.FunctionSpec("record_start", "android.media.AudioRecord", "startRecording", "()V", False)
        first = self.root / "first.so"
        second = self.root / "second.so"
        first.write_bytes(b"\x7fELF\x00android/media/AudioRecord\x00startRecording\x00()V\x00")
        second.write_bytes(b"\x7fELF\x00android.media.AudioRecord\x00startRecordingExtra\x00")
        self.assertEqual(native.jni_candidates(first, [spec]), [{
            "function_id": "record_start", "class_string": "android/media/AudioRecord",
            "method_string": "startRecording", "descriptor_found": True,
        }])
        self.assertEqual(native.jni_candidates(second, [spec]), [])
        first.write_bytes(b"\x7fELF\x00android/media/AudioRecord\x00")
        second.write_bytes(b"\x7fELF\x00startRecording\x00")
        self.assertEqual(native.jni_candidates(first, [spec]), [])
        self.assertEqual(native.jni_candidates(second, [spec]), [])

    def test_jni_candidates_support_regex_and_optional_descriptor(self):
        library = self.root / "regex.so"
        library.write_bytes(b"\x7fELF\x00Landroid/media/AudioRecord;\x00read\x00")
        specs = [scan.FunctionSpec("reads", r"Landroid/media/AudioRecord;", r"read", r"\(.*\)I", True),
                 scan.FunctionSpec("start", "android.media.AudioRecord", "read", "(I)I", False)]
        matches = native.jni_candidates(library, specs)
        self.assertEqual([match["function_id"] for match in matches], ["reads", "start"])
        self.assertEqual([match["descriptor_found"] for match in matches], [False, False])

    def test_jni_candidate_sets_native_evidence_and_records_origin(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("lib/arm64-v8a/libjni.so", b"\x7fELF\x00android/media/AudioRecord\x00startRecording\x00")
        row = {"pkg": "example.app", "status": "ok", "static_microphone_evidence": 0,
               "artifact": str(self.artifact), "artifact_sha256": native.artifact_sha256(self.artifact)}
        specs = [scan.FunctionSpec("record_start", "android.media.AudioRecord", "startRecording", "()V", False)]
        with patch.object(native, "elf_matches", return_value=[]):
            result = native.native_one(row, self.apks, specs=specs, allow_download=False, version_reader=lambda _: "1")
        self.assertEqual(result["native_analysis_status"], "ok")
        self.assertEqual(result["native_audio_evidence"], 1)
        self.assertEqual(result["native_jni_matches"], [{
            "function_id": "record_start", "class_string": "android/media/AudioRecord",
            "method_string": "startRecording", "descriptor_found": False,
            "library": "libjni.so", "component": "example.app.apk", "abi": "arm64-v8a",
        }])

    def test_existing_native_indicator_still_sets_evidence_without_jni_candidate(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("lib/arm64-v8a/libaudio.so", b"\x7fELF\x00unrelated\x00")
        row = {"pkg": "example.app", "status": "ok", "static_microphone_evidence": 0,
               "artifact": str(self.artifact), "artifact_sha256": native.artifact_sha256(self.artifact)}
        with patch.object(native, "elf_matches", return_value=[{"indicator": "aaudio"}]):
            result = native.native_one(row, self.apks, specs=[], allow_download=False, version_reader=lambda _: "1")
        self.assertEqual(result["native_audio_evidence"], 1)
        self.assertEqual(result["native_jni_matches"], [])

    def test_native_fetches_split_bundle_when_base_has_no_libraries(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("AndroidManifest.xml", b"manifest")
        split_apk = self.root / "config.apk"
        with ZipFile(split_apk, "w") as apk:
            apk.writestr("lib/arm64-v8a/libaudio.so", b"\x7fELF\x00android/media/AudioRecord\x00startRecording\x00")
        bundle = self.apks / "example.app.xapk"
        with ZipFile(bundle, "w") as archive:
            archive.write(self.artifact, "base.apk")
            archive.write(split_apk, "config.arm64_v8a.apk")
        row = {"pkg": "example.app", "status": "ok", "static_microphone_evidence": 0,
               "artifact": str(self.artifact), "artifact_sha256": native.artifact_sha256(self.artifact)}
        specs = [scan.FunctionSpec("record_start", "android.media.AudioRecord", "startRecording", "()V", False)]
        with patch.object(native, "acquire", return_value=(bundle, "local")) as acquire, \
             patch.object(native, "elf_matches", return_value=[]):
            result = native.native_one(row, self.apks, specs=specs, allow_download=True, version_reader=lambda _: "1")
        acquire.assert_called_once()
        self.assertEqual(result["native_audio_evidence"], 1)
        self.assertEqual(result["native_artifact"], str(bundle.resolve()))
        self.assertEqual(result["native_jni_matches"][0]["component"], "config.arm64_v8a.apk")

    def test_native_cli_works_without_a_scan_result(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("lib/arm64-v8a/libquiet.so", b"\x7fELFfake")
        output = self.root / "native.json"
        args = ["nativeAnalysis.py", "example.app", "--apk-directory", str(self.apks),
                "--output", str(output), "--local-only"]
        with patch.object(sys, "argv", args), patch.object(native, "elf_matches", return_value=[]):
            self.assertEqual(native.main(), 0)
        result = json.loads(output.read_text())
        self.assertEqual(result["status"], "native_only")
        self.assertIsNone(result["static_microphone_evidence"])
        self.assertEqual(result["native_audio_evidence"], 0)
        self.assertFalse(result["native_java_artifact_verified"])

    def test_native_cli_uses_selected_function_catalog(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("lib/arm64-v8a/libjni.so", b"\x7fELF\x00android/media/AudioRecord\x00customMethod\x00")
        catalog = self.root / "custom-functions.json"
        catalog.write_text(json.dumps({"version": 2, "functions": [{
            "id": "custom", "class_name": "android.media.AudioRecord", "method_name": "customMethod",
        }]}))
        output = self.root / "native-custom.json"
        args = ["nativeAnalysis.py", "example.app", "--apk-directory", str(self.apks),
                "--functions", str(catalog), "--output", str(output), "--local-only"]
        with patch.object(sys, "argv", args), patch.object(native, "elf_matches", return_value=[]):
            self.assertEqual(native.main(), 0)
        result = json.loads(output.read_text())
        self.assertEqual(result["native_audio_evidence"], 1)
        self.assertEqual(result["native_jni_matches"][0]["function_id"], "custom")

    def test_native_cli_missing_local_artifact_reports_download_error(self):
        output = self.root / "native.json"
        args = ["nativeAnalysis.py", "example.app", "--apk-directory", str(self.apks),
                "--output", str(output), "--local-only"]
        with patch.object(sys, "argv", args):
            self.assertEqual(native.main(), 1)
        result = json.loads(output.read_text())
        self.assertEqual(result["status"], "native_only")
        self.assertEqual(result["native_analysis_status"], "download_error")
        self.assertIsNone(result["native_audio_evidence"])

    def test_native_only_download_falls_back_to_single_apk(self):
        with ZipFile(self.artifact, "w") as apk:
            apk.writestr("lib/arm64-v8a/libquiet.so", b"\x7fELFfake")
        row = {"pkg": "example.app", "status": "native_only", "static_microphone_evidence": None}
        def fake_acquire(package, directory, apkeep, **kwargs):
            if kwargs["split_apks"]:
                raise RuntimeError("no split APKs")
            return self.artifact, "google-play"
        with patch.object(native, "acquire", side_effect=fake_acquire) as acquire, \
             patch.object(native, "elf_matches", return_value=[]):
            result = native.native_one(row, self.root / "empty-apks", version_reader=lambda _: "1")
        self.assertEqual(acquire.call_count, 2)
        self.assertEqual(result["native_analysis_status"], "ok")

    def test_download_logging_omits_config_token(self):
        ini = self.root / "apkeep.ini"
        ini.write_text("[google]\nemail=test@example.org\naas_token=private-token-123\n")
        log = self.root / "download.log"
        download.configure_logging("INFO", log)
        with patch.object(download, "acquire", side_effect=RuntimeError("unavailable")):
            row = download.download_one("example.app", self.apks, apkeep_ini=ini)
        self.assertEqual(row["status"], "download_error")
        self.assertIn("example.app", log.read_text())
        self.assertNotIn("private-token-123", log.read_text())

    def test_one_time_rerun_selects_only_old_native_results_and_preserves_source(self):
        source = self.root / "input.jsonl"
        observations = self.root / "observations.jsonl"
        output = self.root / "observations_jni_rerun.jsonl"
        inputs = [{"pkg": "old.native", "version": "1"},
                  {"pkg": "new.native", "version": "1"},
                  {"pkg": "java.only", "version": "1"}]
        existing = [{**inputs[0], "native_analysis_status": "ok", "native_audio_evidence": 0},
                    {**inputs[1], "native_analysis_status": "ok", "native_audio_evidence": 0, "native_jni_matches": []},
                    {**inputs[2], "native_analysis_status": "skipped_java_evidence", "native_audio_evidence": None}]
        batch.write_jsonl(source, inputs)
        batch.write_jsonl(observations, existing)
        original_bytes = observations.read_bytes()

        def fake_batch(selected_input, selected_output, **kwargs):
            rows = list(batch.sample_packages(selected_input))
            self.assertEqual([row["pkg"] for row in rows], ["old.native"])
            batch.write_jsonl(selected_output, [{**rows[0], "observation_status": "ok",
                                                "native_analysis_status": "ok", "native_audio_evidence": 1,
                                                "native_jni_matches": [{"function_id": "record_start"}]}])

        args = ["--observations", str(observations), "--input", str(source), "--output", str(output)]
        with patch.object(observation_run.batch, "run", side_effect=fake_batch) as run_batch:
            self.assertEqual(observation_run.main(["rerun-native-jni", *args]), 0)
        run_batch.assert_called_once()
        merged = list(batch.sample_packages(output))
        self.assertEqual([row["pkg"] for row in merged], [row["pkg"] for row in inputs])
        self.assertEqual(merged[0]["native_audio_evidence"], 1)
        self.assertEqual(merged[1:], existing[1:])
        self.assertEqual(observations.read_bytes(), original_bytes)

    def test_one_time_rerun_retains_original_row_after_failure(self):
        old = {"pkg": "old.native", "native_analysis_status": "ok", "native_audio_evidence": 0}
        failed = {"pkg": "old.native", "native_analysis_status": "download_error",
                  "native_audio_evidence": None, "observation_status": "failed"}
        self.assertEqual(observation_run.merge_rows([old], [failed], {"old.native"}), ([old], ["old.native"]))


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.input = self.root / "input.jsonl"
        self.output = self.root / "output.jsonl"
        self.apks = self.root / "apks"
        self.apks.mkdir()
        self.packages = ["first.app", "second.app", "third.app"]
        self.input.write_text("".join(json.dumps({"pkg": p, "version": "1", "policy": "source"}) + "\n" for p in self.packages))
        fake_dir = self.root / "fake"
        fake_dir.mkdir()
        (fake_dir / "pipeline.py").write_text('''
import json, os, pathlib, sys, time
package = sys.argv[1]
output = pathlib.Path(sys.argv[sys.argv.index("--output") + 1])
events = pathlib.Path(os.environ["EVENT_FILE"])
def event(kind):
    with events.open("a") as f:
        f.write(kind + " " + package + "\\n")
event("start")
time.sleep(0.35 if package == "first.app" else 0.05)
if package == os.environ.get("FAIL_PKG"):
    event("end")
    sys.exit(7)
if package == os.environ.get("MALFORM_PKG"):
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text('{"pkg": "wrong.app"}\\n')
    event("end")
    sys.exit(0)
row = {"pkg": package, "status": "ok", "static_microphone_evidence": 1,
       "native_audio_evidence": None, "native_analysis_status": "skipped_java_evidence",
       "cleanup_status": "ok", "observation_status": "ok"}
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(row) + "\\n")
event("end")
''')
        self.fake_dir = fake_dir
        self.events = self.root / "events.txt"

    def run_batch(self, **kwargs):
        with patch.object(batch, "BASE", self.fake_dir), patch.dict(os.environ, {"EVENT_FILE": str(self.events)}):
            return batch.run(self.input, self.output, processes=2, apk_directory=self.apks, **kwargs)

    def test_barrier_output_order_and_default_failure_skip(self):
        with patch.dict(os.environ, {"FAIL_PKG": "second.app"}):
            counts = self.run_batch()
        self.assertEqual(counts, {"total": 3, "successful": 2, "failed": 1, "skipped": 0})
        events = self.events.read_text().splitlines()
        self.assertLess(events.index("end first.app"), events.index("start third.app"))
        self.assertLess(events.index("end second.app"), events.index("start third.app"))
        rows = [json.loads(line) for line in self.output.read_text().splitlines()]
        self.assertEqual([r["pkg"] for r in rows], self.packages)
        self.assertTrue(all(r["policy"] == "source" for r in rows))
        self.assertEqual(rows[1]["status"], "pipeline_error")
        before = self.events.read_text()
        with patch.dict(os.environ, {"FAIL_PKG": ""}):
            self.assertEqual(self.run_batch()["failed"], 1)
        self.assertEqual(self.events.read_text(), before)
        with patch.dict(os.environ, {"FAIL_PKG": ""}):
            self.assertEqual(self.run_batch(retry_all=True)["failed"], 0)
        self.assertEqual(self.events.read_text().count("start second.app"), 2)
        self.assertEqual(self.events.read_text().count("start first.app"), 1)

    def test_store_listing_404_keeps_null_row_without_worker(self):
        def listing_error(package):
            attempts = []
            for country in ("US", "DE"):
                url = f"https://play.google.com/store/apps/details?id={package}&hl=en&gl={country}"
                attempts.append(f"HTTP fetch failed for {url}: 404 Client Error: Not Found for url: {url}")
            return "CrawlError: Metadata unavailable: " + "; ".join(attempts)

        rows = [
            {"pkg": "first.app", "declaration_error": listing_error("first.app")},
            {"pkg": "second.app"},
            {"pkg": "third.app", "declaration_error": "CrawlError: Policy unavailable: "
             "HTTP fetch failed for https://developer.example/policy: 404 Client Error"},
        ]
        self.input.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.assertTrue(batch.store_listing_404(rows[0]))
        self.assertFalse(batch.store_listing_404(rows[2]))
        self.assertFalse(batch.store_listing_404({"declaration_error":
            listing_error("first.app").replace("gl=DE: 404 Client Error", "gl=DE: timeout")}))
        self.assertEqual(self.run_batch(), {"total": 3, "successful": 2, "failed": 0, "skipped": 1})
        results = [json.loads(line) for line in self.output.read_text().splitlines()]
        self.assertEqual([row["pkg"] for row in results], self.packages)
        self.assertEqual(results[0]["observation_status"], "skipped")
        self.assertEqual(results[0]["status"], "store_listing_404")
        self.assertIsNone(results[0]["static_microphone_evidence"])
        self.assertIsNone(results[0]["native_audio_evidence"])
        self.assertEqual(results[0]["declaration_error"], rows[0]["declaration_error"])
        events = self.events.read_text()
        self.assertNotIn("start first.app", events)
        self.assertIn("start second.app", events)
        self.assertIn("start third.app", events)
        self.assertEqual(self.run_batch(retry_all=True)["skipped"], 1)
        self.assertEqual(self.events.read_text(), events)

    def test_resume_recovers_unmerged_completed_worker(self):
        root = batch.work_directory(self.output)
        root.mkdir()
        batch.initialize_work(self.input, self.output, root)
        attempt = root / "attempts" / "first.app" / "done.json"
        batch.write_json(attempt, observation("first.app"))
        batch.write_json(batch.pending_path(root, "first.app"), {"attempt": str(attempt)})
        with patch.dict(os.environ, {"FAIL_PKG": ""}):
            self.run_batch()
        self.assertEqual(self.events.read_text().count("start first.app"), 0)
        self.assertEqual(len(self.output.read_text().splitlines()), 3)

    def test_interrupted_worker_without_result_is_rescheduled(self):
        root = batch.work_directory(self.output)
        root.mkdir()
        batch.initialize_work(self.input, self.output, root)
        attempt = root / "attempts" / "first.app" / "missing.json"
        batch.write_json(batch.pending_path(root, "first.app"), {"attempt": str(attempt)})
        with patch.dict(os.environ, {"FAIL_PKG": ""}):
            counts = self.run_batch()
        self.assertEqual(counts["successful"], 3)
        self.assertEqual(self.events.read_text().count("start first.app"), 1)

    def test_malformed_worker_result_is_recorded_as_failure(self):
        with patch.dict(os.environ, {"MALFORM_PKG": "second.app", "FAIL_PKG": ""}):
            counts = self.run_batch()
        self.assertEqual(counts["failed"], 1)
        rows = [json.loads(line) for line in self.output.read_text().splitlines()]
        self.assertEqual(rows[1]["status"], "pipeline_error")
        self.assertIn("invalid result", rows[1]["error"])

    def test_changed_input_is_rejected(self):
        with patch.dict(os.environ, {"FAIL_PKG": ""}):
            self.run_batch()
        self.input.write_text(self.input.read_text().replace('"policy": "source"', '"policy": "changed"'))
        with self.assertRaisesRegex(ValueError, "different input"):
            self.run_batch()

    def test_batch_preflight_stops_before_work_or_download(self):
        with patch.object(batch, "require_scanner_dependencies", side_effect=RuntimeError("missing loguru")):
            with self.assertRaisesRegex(RuntimeError, "missing loguru"):
                batch.run(self.input, self.output, processes=1, apk_directory=self.apks)
        self.assertFalse(self.output.exists())
        self.assertFalse(batch.work_directory(self.output).exists())

    def test_real_local_only_workers_write_merged_failure_rows(self):
        counts = batch.run(self.input, self.output, processes=2, apk_directory=self.apks,
                           local_only=True, worker_timeout=30)
        self.assertEqual(counts, {"total": 3, "successful": 0, "failed": 3, "skipped": 0})
        rows = [json.loads(line) for line in self.output.read_text().splitlines()]
        self.assertEqual([row["pkg"] for row in rows], self.packages)
        self.assertTrue(all(row["policy"] == "source" and row["status"] == "download_error" for row in rows))
        self.assertTrue(all(row["cleanup_status"] == "ok" for row in rows))


if __name__ == "__main__":
    unittest.main()
