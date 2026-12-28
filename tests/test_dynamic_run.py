"""Offline checks for MicAlign dynamic selection and checkpointing."""

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "DynamicCodeAnalysis"))
from run_common import read_jsonl, write_jsonl
import run_common
import run_dynamic_analysis as runner
import runtime_paths

spec = importlib.util.spec_from_file_location("mic_align_dynamic", ROOT / "DynamicCodeAnalysis" / "run.py")
dynamic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dynamic)


def eligible_row(package="yes.app"):
    return {"pkg": package, "expectation_value": 0, "declaration_value": 0,
            "observation_status": "ok", "static_microphone_evidence": 0,
            "native_audio_evidence": 0}


class DynamicRunTests(unittest.TestCase):
    def test_selects_all_four_zero_values_and_merges_full_cohort(self):
        candidate = eligible_row()
        rows = [candidate,
                {**candidate, "pkg": "expected.app", "expectation_value": 0.5},
                {**candidate, "pkg": "declared.app", "declaration_value": 1},
                {**candidate, "pkg": "java.app", "static_microphone_evidence": 1},
                {**candidate, "pkg": "native.app", "native_audio_evidence": 1},
                {**candidate, "pkg": "failed.app", "observation_status": "failed"},
                {**candidate, "pkg": "unknown.app", "native_audio_evidence": None}]
        self.assertEqual([r["pkg"] for r in rows if dynamic.eligible(r, "pipeline")], ["yes.app"])
        self.assertFalse(dynamic.eligible({**candidate, "expectation_value": False}, "pipeline"))
        merged = dynamic.merge_results(rows, [{**candidate, "dynamicExplorationStatus": "completed",
                                               "dynamicRequestedPermission": True}], "pipeline")
        self.assertEqual([r["pkg"] for r in merged], [r["pkg"] for r in rows])
        self.assertEqual(merged[0]["dynamicRunStatus"], "completed")
        self.assertEqual(merged[0]["dynamic_audio_evidence"], 1)
        self.assertEqual([row["observation_value"] for row in merged],
                         [1, None, None, 1, 1, None, None])
        self.assertTrue(all(r["dynamic_audio_evidence"] is None for r in merged[1:]))
        self.assertTrue(all(r["dynamicRunStatus"] == "not_required" for r in merged[1:]))
        self.assertEqual(merged[1]["dynamicSkipReason"], "expectation_or_declaration_not_zero")
        self.assertEqual(merged[3]["dynamicSkipReason"], "java_audio_evidence")
        self.assertEqual(merged[4]["dynamicSkipReason"], "native_audio_evidence")
        self.assertEqual(merged[5]["dynamicSkipReason"], "observation_failed")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            dynamic.merge_results(rows, [], "pipeline")
        with self.assertRaisesRegex(ValueError, "differs"):
            dynamic.merge_results(rows, [{**candidate, "pkg": "wrong.app"}], "pipeline")

    def test_analysis_uses_static_zero_and_all_uses_every_row(self):
        candidate = eligible_row()
        rows = [candidate,
                {**candidate, "pkg": "declared.app", "declaration_value": 1},
                {**candidate, "pkg": "expected.app", "expectation_value": 1},
                {**candidate, "pkg": "java.app", "static_microphone_evidence": 1},
                {**candidate, "pkg": "native.app", "native_audio_evidence": 1},
                {**candidate, "pkg": "failed.app", "observation_status": "failed"},
                {**candidate, "pkg": "unknown.app", "native_audio_evidence": None}]
        self.assertEqual([r["pkg"] for r in rows if dynamic.eligible(r, "analysis")],
                         ["yes.app", "declared.app", "expected.app"])
        self.assertEqual([r["pkg"] for r in rows if dynamic.eligible(r, "pipeline")],
                         ["yes.app"])
        self.assertEqual([r["pkg"] for r in rows if dynamic.eligible(r, "all")],
                         [r["pkg"] for r in rows])
        self.assertFalse(dynamic.eligible({**candidate, "static_microphone_evidence": False}, "analysis"))
        results = [{**r, "dynamicExplorationStatus": "completed"} for r in rows]
        self.assertEqual(len(dynamic.merge_results(rows, results, "all")), len(rows))

    def test_combined_observation_value_requires_complete_negative_checks(self):
        negative = {**eligible_row(), "dynamicExplorationStatus": "completed",
                    "dynamic_audio_evidence": 0, "dynamicHookTriggered": False}
        cases = [
            ({}, 0),
            ({"static_microphone_evidence": 1, "dynamicExplorationStatus": "failed"}, 1),
            ({"native_audio_evidence": 1, "dynamicExplorationStatus": "failed"}, 1),
            ({"dynamic_audio_evidence": 1, "dynamicExplorationStatus": "failed"}, 1),
            ({"dynamicHookTriggered": True, "dynamicExplorationStatus": "failed"}, 1),
            ({"dynamicExplorationStatus": "failed"}, None),
            ({"dynamic_audio_evidence": None}, None),
            ({"dynamicHookTriggered": None}, None),
            ({"observation_status": "failed"}, None),
        ]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.assertEqual(dynamic.combined_observation_value({**negative, **changes}), expected)
        self.assertIsNone(dynamic.combined_observation_value({
            **negative, "observation_status": "skipped", "static_microphone_evidence": None,
            "native_audio_evidence": None, "dynamic_audio_evidence": None}))

    def test_stage_passes_candidates_to_runner_and_records_full_output(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source, output = base / "observation.jsonl", base / "full.jsonl"
            rows = [eligible_row(), {**eligible_row("skip.app"), "native_audio_evidence": 1}]
            write_jsonl(source, rows)
            seen = []

            def fake_run(input_path, result_path, **options):
                candidates = read_jsonl(input_path)
                seen.extend(r["pkg"] for r in candidates)
                self.assertEqual(options["device"], "9A251FFAZ00CZ6")
                write_jsonl(result_path, [{**r, "dynamicExplorationStatus": "completed"}
                                          for r in candidates])
                return 0

            with patch.object(dynamic, "DATA", base), \
                 patch.object(dynamic, "WORK", base), \
                 patch.object(dynamic, "stage_input", return_value=source), \
                 patch.object(dynamic, "stage_output", return_value=output), \
                 patch.object(dynamic, "record_stage") as record, \
                 patch.object(dynamic, "validate_runtime"), \
                 patch.object(runner, "run", fake_run), \
                 patch.object(sys, "argv", ["run.py", "--mode", "pipeline"]):
                dynamic.main()
            self.assertEqual(seen, ["yes.app"])
            result = read_jsonl(output)
            self.assertEqual(len(result), 2)
            self.assertIsNone(result[0]["dynamic_audio_evidence"])
            self.assertIsNone(result[1]["dynamic_audio_evidence"])
            self.assertIsNone(result[0]["observation_value"])
            self.assertEqual(result[1]["observation_value"], 1)
            self.assertEqual(result[1]["dynamicRunStatus"], "not_required")
            self.assertEqual(len(read_jsonl(base / "candidate_input.jsonl")), 1)
            record.assert_called_once_with("dynamic", output)

    def test_all_requires_explicit_input_and_prepare_is_mode_specific(self):
        with patch.object(sys, "argv", ["run.py", "--prepare-only"]), \
             self.assertRaises(SystemExit) as failure:
            dynamic.main()
        self.assertEqual(failure.exception.code, 2)
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "input.jsonl"
            write_jsonl(source, [eligible_row(), {**eligible_row("other.app"),
                                                   "native_audio_evidence": 1}])
            with patch.object(dynamic, "WORK", base), \
                 patch.object(dynamic, "stage_input", return_value=source), \
                 patch.object(dynamic, "record_stage") as record:
                for mode, count in (("all", 2), ("analysis", 1), ("pipeline", 1)):
                    with patch.object(sys, "argv", ["run.py", "--mode", mode,
                                                    "--input", str(source), "--prepare-only"]):
                        dynamic.main()
                    candidates = list(base.glob(f"input_Dy-{mode}-candidates-*.jsonl"))
                    self.assertEqual(len(candidates), 1)
                    self.assertEqual(len(read_jsonl(candidates[0])), count)
                record.assert_not_called()

    def test_runtime_environment_uses_local_tools_and_config(self):
        environment = runtime_paths.runtime_env("serial")
        self.assertEqual(environment["ANDROID_SERIAL"], "serial")
        self.assertEqual(environment["ADB_VENDOR_KEYS"], str(runtime_paths.ADB_KEY))
        self.assertEqual(environment["MOBILERUN_CONFIG"], str(runtime_paths.MOBILERUN_CONFIG))
        self.assertTrue(environment["PATH"].startswith(str(runtime_paths.ADB.parent)))
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            log = base / "retry.log"
            log.write_text("httpx.ConnectError: connection refused\n")
            with patch.object(runtime_paths, "ROOT", base):
                self.assertEqual(runner.log_transient_reason("retry.log"),
                                 "network or remote service unavailable")

    def test_failed_attempt_resumes_only_in_include_failed_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source, output = base / "input.jsonl", base / "result.jsonl"
            write_jsonl(source, [{"pkg": "yes.app", "label": "WWVz"}])
            attempts = []

            def fake_explore(*args, **kwargs):
                attempts.append(1)
                completed = len(attempts) > 1
                return {"completed": completed, "granted": False, "hook_ids": [],
                        "trajectory": None, "log": "log", "frida_log": "frida",
                        "mobilerun_log": "mobile", "error": None if completed else "fixture failure"}

            with patch.object(runner, "decoded_label", return_value="Yes"), \
                 patch.object(runner, "ensure_frida_server", return_value="1234"), \
                 patch.object(runner, "install_one", return_value={"log": "install", "error": None,
                                                               "verified": True}), \
                 patch.object(runner, "explore_one", fake_explore), \
                 patch.object(runner, "granted_permissions", return_value=[]), \
                 patch.object(runner, "uninstall_app"):
                self.assertEqual(runner.run(source, output, retries=0,
                                            resume_mode="untouched", log_dir=base / "logs"), 1)
                self.assertEqual(runner.run(source, output, retries=0,
                                            resume_mode="untouched", log_dir=base / "logs"), 0)
                self.assertEqual(len(attempts), 1)
                self.assertEqual(runner.run(source, output, retries=0,
                                            resume_mode="include-failed", log_dir=base / "logs"), 0)
            self.assertEqual(len(attempts), 2)
            completed = read_jsonl(output)[0]
            self.assertEqual(completed["dynamicExplorationStatus"], "completed")
            self.assertEqual(completed["dynamic_audio_evidence"], 0)

    def test_retry_transient_requires_specific_infrastructure_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            narrative = Path(temp) / "narrative.log"
            narrative.write_text("The app displays a network error and asks for login.\n")
            tool_error = Path(temp) / "tool.log"
            tool_error.write_text("httpx.ConnectError: connection refused\n")
            old_error = Path(temp) / "install.log"
            old_error.write_text(
                "INFO test.app: current installer=None\n"
                "RuntimeError: adb: device 'serial' not found\n"
                "INFO test.app: current installer=None\n"
                "RuntimeError: Play Store install unverified (MobileRun status=1, installer=None)\n"
            )
            cases = [
                ({}, "full"),
                ({"dynamicInstallStatus": "failed", "dynamicInstallError":
                  "adb: device 'serial' not found"}, "full"),
                ({"dynamicInstallStatus": "failed", "dynamicInstallError":
                  "cmd: Can't find service: package"}, "full"),
                ({"dynamicInstallStatus": "failed", "dynamicInstallError":
                  "Play Store install unverified (MobileRun status=1, installer=None)",
                  "dynamicInstallLog": str(old_error)}, None),
                ({"dynamicInstallStatus": "completed", "dynamicExplorationStatus": "failed",
                  "dynamicExplorationError": "Frida exited before the hooks became ready: "
                  "Failed to spawn: need Gadget to attach on jailed Android"}, "full"),
                ({"dynamicInstallStatus": "completed", "dynamicExplorationStatus": "failed",
                  "dynamicExplorationError": "MobileRun exited 1",
                  "dynamicMobileRunLog": str(narrative)}, None),
                ({"dynamicInstallStatus": "completed", "dynamicExplorationStatus": "failed",
                  "dynamicExplorationError": "MobileRun exited 1",
                  "dynamicMobileRunLog": str(tool_error)}, "full"),
                ({"dynamicInstallStatus": "completed", "dynamicExplorationStatus": "failed",
                  "dynamicExplorationError": "target app exited during exploration"}, None),
                ({"dynamicExplorationStatus": "completed", "dynamicPlayStoreVerified": True,
                  "dynamicUninstallStatus": "failed", "dynamicUninstallError":
                  "adb: device 'serial' not found"}, "cleanup"),
                ({"dynamicExplorationStatus": "completed", "dynamicPlayStoreVerified": True,
                  "dynamicUninstallStatus": "completed", "dynamicGrantedPermissionsError":
                  "adb: device 'serial' not found"}, "cleanup"),
            ]
            for fields, expected in cases:
                with self.subTest(fields=fields):
                    self.assertEqual(runner.retry_decision({"pkg": "test.app", **fields})[0],
                                     expected)

    def test_retry_transient_keeps_app_failures_and_only_repairs_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source, output = base / "input.jsonl", base / "result.jsonl"
            packages = ["new.app", "device.app", "login.app", "old.app"]
            write_jsonl(source, [{"pkg": pkg, "label": "VGVzdA=="} for pkg in packages])
            saved = read_jsonl(source)
            saved[1].update(dynamicInstallStatus="failed", dynamicInstallError=
                            "adb: device 'serial' not found", dynamicExplorationStatus="skipped")
            saved[2].update(dynamicInstallStatus="completed", dynamicExplorationStatus="failed",
                            dynamicExplorationError="MobileRun exited 1")
            saved[3].update(dynamicInstallStatus="completed", dynamicExplorationStatus="completed",
                            dynamicPlayStoreVerified=True, dynamicUninstallStatus="failed",
                            dynamicUninstallError="adb: device 'serial' not found",
                            dynamicHookIds=["audio_record_start"], dynamicExplorationAttempts=2)
            write_jsonl(output, saved)
            installs = []
            explorations = []
            uninstalls = []

            def fake_install(pkg, *args, **kwargs):
                installs.append(pkg)
                return {"log": "install", "error": None, "verified": True}

            def fake_explore(pkg, *args, **kwargs):
                explorations.append(pkg)
                return {"completed": True, "granted": False, "hook_ids": [],
                        "trajectory": None, "log": "log", "frida_log": "frida",
                        "mobilerun_log": "mobile", "error": None}

            with patch.object(runner, "ensure_frida_server", return_value="1234"), \
                 patch.object(runner, "install_one", side_effect=fake_install), \
                 patch.object(runner, "explore_one", side_effect=fake_explore), \
                 patch.object(runner, "granted_permissions", return_value=[]), \
                 patch.object(runner, "uninstall_app", side_effect=lambda pkg, device: uninstalls.append(pkg)):
                self.assertEqual(runner.run(source, output, retries=0,
                                            resume_mode="retry-transient", log_dir=base / "logs"), 0)
            self.assertEqual(installs, ["new.app", "device.app"])
            self.assertEqual(explorations, ["new.app", "device.app"])
            self.assertEqual(uninstalls, ["new.app", "device.app", "old.app"])
            result = read_jsonl(output)
            self.assertEqual(result[2], {**saved[2], "dynamic_audio_evidence": None})
            self.assertEqual(result[3]["dynamicHookIds"], ["audio_record_start"])
            self.assertEqual(result[3]["dynamicExplorationAttempts"], 2)
            self.assertEqual(result[3]["dynamicUninstallStatus"], "completed")
            self.assertIsNone(result[3]["dynamicUninstallError"])

    def test_retry_transient_rechecks_permission_without_reexploration(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source, output = base / "input.jsonl", base / "result.jsonl"
            write_jsonl(source, [{"pkg": "yes.app", "label": "WWVz"}])
            write_jsonl(output, [{"pkg": "yes.app", "label": "WWVz",
                                  "dynamicInstallStatus": "completed",
                                  "dynamicExplorationStatus": "completed",
                                  "dynamicPlayStoreVerified": True,
                                  "dynamicUninstallStatus": "completed",
                                  "dynamicGrantedPermissionsError": "adb: device 'serial' not found",
                                  "dynamicHookIds": ["audio_record_start"]}])
            with patch.object(runner, "ensure_frida_server") as frida, \
                 patch.object(runner, "install_one") as install, \
                 patch.object(runner, "explore_one") as explore, \
                 patch.object(runner, "granted_permissions", return_value=["android.permission.RECORD_AUDIO"]), \
                 patch.object(runner, "uninstall_app") as uninstall:
                self.assertEqual(runner.run(source, output, retries=0,
                                            resume_mode="retry-transient", log_dir=base / "logs"), 0)
            frida.assert_not_called()
            install.assert_not_called()
            explore.assert_not_called()
            uninstall.assert_not_called()
            row = read_jsonl(output)[0]
            self.assertIsNone(row["dynamicGrantedPermissionsError"])
            self.assertEqual(row["dynamicGrantedPermissions"], ["android.permission.RECORD_AUDIO"])
            self.assertEqual(row["dynamicHookIds"], ["audio_record_start"])

    def test_observation_change_invalidates_dynamic_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            manifest = base / "run_manifest.json"
            manifest.write_text(json.dumps({"observation": "old.jsonl", "dynamic": "old-dynamic.jsonl"}))
            with patch.object(run_common, "DATA", base), patch.object(run_common, "MANIFEST", manifest):
                run_common.record_stage("observation", base / "new.jsonl")
            self.assertNotIn("dynamic", json.loads(manifest.read_text()))


if __name__ == "__main__":
    unittest.main()
