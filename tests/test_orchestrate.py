"""Offline checks for orchestrator validation, isolation, and resume."""

import base64
import json
import tempfile
import unittest
import logging
from pathlib import Path
from unittest.mock import patch

import orchestrate as orch
from Sampling.sample_jsonl import sample_jsonl
from run_common import read_jsonl, write_jsonl


def app(package):
    return {"pkg": package, "label": base64.b64encode(package.encode()).decode()}


class OrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.config = orch.load_config(orch.DEFAULT_CONFIG)

    def test_default_config_and_modes(self):
        self.assertEqual(self.config["sampling"]["size"], 600)
        self.assertEqual(self.config["expectation"]["workers"], 4)
        self.assertEqual(self.config["dynamic"]["explore_steps"], 120)
        self.assertEqual(orch.stage_mode("declaration", "filter"), "pipeline")
        self.assertEqual(orch.stage_mode("observation", "analysis"), "analysis")
        self.assertEqual(orch.stage_mode("dynamic", "analysis"), "analysis")
        self.assertEqual(orch.stage_mode("dynamic", "filter", True), "all")
        command = orch.stage_command("dynamic", self.config, Path("input.jsonl"),
                                     Path("output.jsonl"), "filter")
        self.assertEqual(command[command.index("--mode") + 1], "pipeline")
        self.assertIn("--resume-mode", command)
        self.assertEqual(command[command.index("--explore-steps") + 1], "120")

    def test_config_rejects_bad_types_and_conflicts(self):
        raw = json.loads(orch.DEFAULT_CONFIG.read_text())
        del raw["sampling"]["seed"]
        with self.assertRaisesRegex(ValueError, "sampling config keys"):
            orch.validate_config(raw, orch.ROOT)
        raw["sampling"]["seed"] = 42
        raw["sampling"]["size"] = True
        with self.assertRaisesRegex(ValueError, "sampling.size"):
            orch.validate_config(raw, orch.ROOT)
        raw["sampling"]["size"] = 2
        raw["expectation"]["seeds"] = [1]
        with self.assertRaisesRegex(ValueError, "seeds"):
            orch.validate_config(raw, orch.ROOT)
        raw["expectation"]["seeds"] = None
        raw["observation"]["functions"] = None
        with self.assertRaisesRegex(ValueError, "observation.functions"):
            orch.validate_config(raw, orch.ROOT)

    def test_input_checks_each_line_and_skipped_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.jsonl"
            write_jsonl(path, [app("one.app"), app("two.app")])
            packages, first, pair = orch.validate_input(path)
            self.assertEqual(packages, ["one.app", "two.app"])
            self.assertEqual(first["pkg"], "one.app")
            self.assertEqual(len(pair), 2)
            path.write_text(json.dumps(app("one.app")) + "\n\n")
            with self.assertRaisesRegex(ValueError, "blank"):
                orch.validate_input(path)
            write_jsonl(path, [app("one.app"), {"pkg": "two.app"}])
            with self.assertRaisesRegex(ValueError, "label"):
                orch.validate_input(path)
            write_jsonl(path, [app("one.app"), app("one.app")])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                orch.validate_input(path)

    def test_main_enforces_strict_sample_size_and_local_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.jsonl"
            write_jsonl(path, [app("one.app"), app("two.app")])
            raw = json.loads(orch.DEFAULT_CONFIG.read_text())
            raw["sampling"]["size"] = 2
            config = Path(temporary) / "config.json"
            config.write_text(json.dumps(raw))
            with self.assertRaises(SystemExit) as caught:
                orch.main(["--input", str(path), "--config", str(config)])
            self.assertEqual(caught.exception.code, 1)
            with patch.object(orch, "run_pipeline", return_value=Path("result.jsonl")) as run:
                orch.main(["--input", str(path), "--config", str(config), "--skipSampling"])
                self.assertTrue(run.call_args.args[3])
            with self.assertRaises(SystemExit) as caught:
                orch.main(["--input", "https://example.com/input.jsonl"])
            self.assertEqual(caught.exception.code, 1)

    def test_smoke_uses_first_app_and_exercises_dynamic_all(self):
        with tempfile.TemporaryDirectory() as temporary:
            run_root = Path(temporary) / "run"
            first, second = app("one.app"), app("two.app")
            commands = []

            def fake_execute(command, scoped_root, log_path):
                commands.append((command, scoped_root, log_path))
                stage = Path(command[1]).parent.name.lower()
                if stage == "dynamiccodeanalysis":
                    stage = "dynamic"
                source = Path(command[command.index("--input") + 1])
                output = Path(command[command.index("--output") + 1])
                if stage == "sampling":
                    output.parent.mkdir(parents=True, exist_ok=True)
                    sample_jsonl(source, output, 1, 42)
                    return
                row = read_jsonl(source)[0]
                result = {**row, orch.REQUIRED_FIELDS[stage]: 0}
                if stage == "expectation":
                    result["expectation_status"] = "classified"
                if stage == "declaration":
                    result.update(declaration_status="classified", declaration_model="fixture")
                if stage == "observation":
                    result["observation_status"] = "ok"
                if stage == "dynamic":
                    result.update(dynamicRunStatus="completed", dynamicInstallStatus="completed",
                                  dynamicUninstallStatus="completed")
                write_jsonl(output, [result])

            with patch.object(orch, "execute_stage", side_effect=fake_execute):
                orch.run_smoke(self.config, first, [first, second], "filter", run_root, 1,
                               logging.getLogger("smoke-test"))
            self.assertEqual(len(commands), 5)
            dynamic_command = commands[-1][0]
            self.assertEqual(dynamic_command[dynamic_command.index("--mode") + 1], "all")
            self.assertEqual(dynamic_command[dynamic_command.index("--explore-steps") + 1], "10")
            self.assertTrue(all(root.is_relative_to(run_root / "smoke")
                                for _, root, _ in commands))
            self.assertEqual(read_jsonl(run_root / "smoke/attempt-1/data/dynamic.jsonl")[0]["pkg"],
                             "one.app")

    def test_sampling_subprocess_keeps_its_manifest_in_run_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "input.jsonl"
            write_jsonl(source, [app("one.app"), app("two.app"), app("three.app")])
            run_root = base / "run"
            output = orch.stage_output("sampling", self.config, run_root)
            self.config["sampling"]["size"] = 2
            command = orch.stage_command("sampling", self.config, source, output, "filter")
            orch.execute_stage(command, run_root, run_root / "logs/sampling.log")
            self.assertEqual(len(read_jsonl(output)), 2)
            manifest = json.loads((run_root / "data/run_manifest.json").read_text())
            self.assertEqual(orch.ROOT / manifest["sampling"], output)

    def test_smoke_accepts_only_the_expected_dynamic_step_cap(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            output, mobile, frida = (base / name for name in ("result.jsonl", "mobile.log", "frida.log"))
            mobile.write_text("Goal failed: Reached max step count of 20 steps\n")
            frida.write_text("Frida ready\n")
            row = {**app("one.app"), "dynamicRunStatus": "failed",
                   "dynamicInstallStatus": "completed", "dynamicUninstallStatus": "completed",
                   "dynamicExplorationStatus": "failed", "dynamicExplorationError": "MobileRun exited 1",
                   "dynamicMobileRunLog": str(mobile), "dynamicFridaLog": str(frida)}
            write_jsonl(output, [row])
            self.assertTrue(orch.verify_smoke_result("dynamic", output, 20))
            mobile.write_text("Operation timed out after 1000 seconds\n")
            with self.assertRaisesRegex(ValueError, "Live smoke test failed"):
                orch.verify_smoke_result("dynamic", output, 20)

    def test_resume_reuses_stages_and_interrupted_checkpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "input.jsonl"
            write_jsonl(source, [app("one.app"), app("two.app"), app("three.app")])
            packages, first, pair = orch.validate_input(source)
            self.config["sampling"]["size"] = 2
            calls, smokes = [], []
            fail_once = {"observation": True}

            def fake_execute(command, run_root, log_path):
                stage = Path(command[1]).parent.name.lower()
                if stage == "dynamiccodeanalysis":
                    stage = "dynamic"
                calls.append(stage)
                if stage == "observation" and fail_once["observation"]:
                    fail_once["observation"] = False
                    raise orch.OrchestratorError("interrupted")
                input_path = Path(command[command.index("--input") + 1])
                output = Path(command[command.index("--output") + 1])
                if stage == "sampling":
                    output.parent.mkdir(parents=True, exist_ok=True)
                    sample_jsonl(input_path, output, 2, 42)
                    return
                rows = read_jsonl(input_path)
                field = orch.REQUIRED_FIELDS[stage]
                write_jsonl(output, [{**row, field: "ok"} for row in rows])
                log_path.parent.mkdir(parents=True, exist_ok=True)
                log_path.write_text(stage + "\n")

            with patch.object(orch, "RUNS", base / "runs"), \
                 patch.object(orch, "validate_prerequisites"), \
                 patch.object(orch, "run_smoke", side_effect=lambda *args: smokes.append(1)), \
                 patch.object(orch, "execute_stage", side_effect=fake_execute):
                with self.assertRaisesRegex(ValueError, "interrupted"):
                    orch.run_pipeline(source, self.config, "filter", False, False,
                                      packages, first, pair)
                self.assertEqual(calls, ["sampling", "expectation", "declaration", "observation"])
                output = orch.run_pipeline(source, self.config, "filter", False, True,
                                           packages, first, pair)
                self.assertEqual(calls, ["sampling", "expectation", "declaration",
                                         "observation", "observation", "dynamic"])
                self.assertEqual(len(smokes), 2)
                self.assertEqual(len(read_jsonl(output)), 2)
                state = json.loads((output.parent.parent / "state.json").read_text())
                self.assertTrue(all(entry["status"] == "complete" for entry in state["stages"].values()))
                self.assertTrue((output.parent.parent / "logs/orchestrator.log").is_file())
                output.write_text("tampered\n")
                with self.assertRaises((ValueError, json.JSONDecodeError)):
                    orch.run_pipeline(source, self.config, "filter", False, True,
                                      packages, first, pair)

    def test_resume_recovers_sample_written_before_progress_update(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "input.jsonl"
            write_jsonl(source, [app("one.app"), app("two.app"), app("three.app")])
            packages, first, pair = orch.validate_input(source)
            self.config["sampling"]["size"] = 2
            invoked = []
            fail_once = [True]

            def fake_execute(command, run_root, log_path):
                stage = Path(command[1]).parent.name.lower()
                if stage == "dynamiccodeanalysis":
                    stage = "dynamic"
                invoked.append(stage)
                input_path = Path(command[command.index("--input") + 1])
                output = Path(command[command.index("--output") + 1])
                if stage == "sampling":
                    output.parent.mkdir(parents=True, exist_ok=True)
                    sample_jsonl(input_path, output, 2, 42)
                else:
                    write_jsonl(output, [{**row, orch.REQUIRED_FIELDS[stage]: 0}
                                         for row in read_jsonl(input_path)])

            original_verify = orch.verify_output

            def interrupted_verify(stage, output, source_packages, sample_size=None):
                if stage == "sampling" and fail_once[0]:
                    fail_once[0] = False
                    raise orch.OrchestratorError("interrupted after write")
                return original_verify(stage, output, source_packages, sample_size)

            with patch.object(orch, "RUNS", base / "runs"), \
                 patch.object(orch, "validate_prerequisites"), \
                 patch.object(orch, "run_smoke"), \
                 patch.object(orch, "execute_stage", side_effect=fake_execute), \
                 patch.object(orch, "verify_output", side_effect=interrupted_verify):
                with self.assertRaisesRegex(ValueError, "interrupted after write"):
                    orch.run_pipeline(source, self.config, "filter", False, False,
                                      packages, first, pair)
                orch.run_pipeline(source, self.config, "filter", False, True,
                                  packages, first, pair)
            self.assertEqual(invoked.count("sampling"), 1)

    def test_skipped_sampling_records_existing_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "sample.jsonl"
            write_jsonl(source, [app("one.app")])
            packages, first, pair = orch.validate_input(source)

            def fake_execute(command, run_root, log_path):
                stage = Path(command[1]).parent.name.lower()
                if stage == "dynamiccodeanalysis":
                    stage = "dynamic"
                self.assertNotEqual(stage, "sampling")
                rows = read_jsonl(Path(command[command.index("--input") + 1]))
                output = Path(command[command.index("--output") + 1])
                write_jsonl(output, [{**row, orch.REQUIRED_FIELDS[stage]: "ok"} for row in rows])

            with patch.object(orch, "RUNS", base / "runs"), \
                 patch.object(orch, "validate_prerequisites"), \
                 patch.object(orch, "run_smoke"), \
                 patch.object(orch, "execute_stage", side_effect=fake_execute):
                output = orch.run_pipeline(source, self.config, "analysis", True, False,
                                           packages, first, pair)
            manifest = json.loads((output.parent / "run_manifest.json").read_text())
            self.assertIn("sampling", manifest)
            self.assertEqual(len(read_jsonl(output)), 1)


if __name__ == "__main__":
    unittest.main()
