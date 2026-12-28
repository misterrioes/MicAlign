"""Offline checks for MicAlign's configurable Expectation stage."""

import json
import os
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch

import run_common
from Expectation import classify_expectation
from Expectation import run as expectation


BUCKETS = {"very unlikely": "0.0-0.1", "unlikely": "0.1-0.5",
           "likely": "0.5-0.9", "very likely": "0.9-1.0"}


class ExpectationTests(unittest.TestCase):
    def test_timeout_is_saved_and_later_retried_without_blocking_next_app(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = self.source(base)
            requested = []
            valid = json.dumps({"bucket": "0.0-0.1", "label": "very unlikely",
                                "explanation": "No audio feature."})

            def fake_classify(record, model, api_url, token, retries, **kwargs):
                def fake_open(_request, timeout):
                    requested.append(record["pkg"])
                    if record["pkg"] == "app.one" and requested.count("app.one") == 1:
                        raise TimeoutError("read timed out")
                    response = {"choices": [{"message": {"content": valid}}]}
                    return BytesIO(json.dumps(response).encode())

                return classify_expectation.classify_app(
                    record, model, api_url, token, retries, open_url=fake_open, **kwargs)

            def classify_many(*args, **kwargs):
                return classify_expectation.classify_many(
                    *args, classify_fn=fake_classify, **kwargs)

            with self.project_data(base) as (_, manifest), \
                 patch.object(run_common, "ROOT", base), \
                 patch.object(expectation, "classify_many", classify_many), \
                 redirect_stdout(StringIO()):
                command = ["--input", str(source), "--models", "fixture",
                           "--retries", "0", "--workers", "1"]
                expectation.main(command)
                state = json.loads(manifest.read_text())
                checkpoint = base / state["expectation_models"]["fixture"]
                rows = run_common.read_jsonl(checkpoint)
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]["expectation_status"], "unrated")
                self.assertIn("timed out", rows[0]["expectation_error"])
                self.assertEqual(rows[1]["expectation_status"], "classified")
                expectation.main(command + ["--retry-failed"])
                rows = run_common.read_jsonl(checkpoint)
                self.assertEqual([row["expectation_status"] for row in rows],
                                 ["classified", "classified"])
                self.assertEqual(requested, ["app.one", "app.two", "app.one"])

    @contextmanager
    def project_data(self, base: Path):
        data = base / "data"
        manifest = data / "run_manifest.json"
        with ExitStack() as stack:
            stack.enter_context(patch.object(expectation, "DATA", data))
            stack.enter_context(patch.object(expectation, "MANIFEST", manifest))
            stack.enter_context(patch.object(run_common, "DATA", data))
            stack.enter_context(patch.object(run_common, "MANIFEST", manifest))
            stack.enter_context(patch.object(expectation, "load_gateway_token", return_value="fixture"))
            stack.enter_context(patch.object(expectation, "configure_logging", return_value=base / "log"))
            yield data, manifest

    @staticmethod
    def source(base: Path, packages=("app.one", "app.two")) -> Path:
        source = base / "sample.jsonl"
        run_common.write_jsonl(source, [{"pkg": package} for package in packages])
        return source

    def test_default_models_classify_all_rows_and_resume_without_requests(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = self.source(base)
            requested = []
            labels = dict(zip(expectation.DEFAULT_MODELS,
                              ("very unlikely", "unlikely", "very likely")))

            def fake_many(rows, model, *_args, **_kwargs):
                for row in rows:
                    requested.append((model, row["pkg"]))
                    label = labels[model]
                    yield row, BUCKETS[label], label, "fixture", None

            with self.project_data(base) as (data, manifest), \
                 patch.object(run_common, "ROOT", base), \
                 patch.object(expectation, "classify_many", fake_many), \
                 redirect_stdout(StringIO()):
                data.mkdir()
                manifest.write_text(json.dumps({"sampling": "sample.jsonl"}))
                expectation.main([])
                first = json.loads(manifest.read_text())
                self.assertEqual(first["expectation_active_models"], list(expectation.DEFAULT_MODELS))
                self.assertEqual(len(first["expectation_models"]), 3)
                self.assertFalse(Path(first["expectation"]).is_absolute())
                result = run_common.read_jsonl(run_common.resolve_manifest_ref(first["expectation"]))
                self.assertEqual([row["pkg"] for row in result], ["app.one", "app.two"])
                self.assertEqual([row["expectation_value"] for row in result], [0.5, 0.5])
                self.assertNotIn("ai_label", result[0])
                self.assertEqual(list(result[0]["expectation_models"]), list(expectation.DEFAULT_MODELS))
                self.assertTrue(all(run_common.resolve_manifest_ref(path).parent == data
                                    for path in first["expectation_models"].values()))
                self.assertEqual(len(requested), 6)
                expectation.main([])
                self.assertEqual(len(requested), 6)

    def test_completed_model_invalidates_downstream_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = self.source(base, ("app.one",))
            with self.project_data(base) as (data, manifest):
                data.mkdir()
                manifest.write_text(json.dumps({
                    "sampling": str(source), "expectation": "old.jsonl",
                    "expectation_active_models": ["old"],
                    "declaration": "old.jsonl", "observation": "old.jsonl",
                    "dynamic": "old.jsonl", "observation_batch": "old.jsonl",
                }))
                run_common.record_model("new", data / "new.jsonl", source,
                                        expectation.sha256_file(source))
                state = json.loads(manifest.read_text())
                self.assertEqual(state["sampling"], str(source))
                self.assertEqual(list(state["expectation_models"]), ["new"])
                for key in ("expectation", "expectation_active_models", "declaration",
                            "observation", "dynamic", "observation_batch"):
                    self.assertNotIn(key, state)

    def test_one_model_uses_consensus_shape_and_custom_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = self.source(base, ("app.one",))
            output = base / "nested" / "final.jsonl"

            def fake_many(rows, model, *_args, **_kwargs):
                for row in rows:
                    yield row, BUCKETS["very likely"], "very likely", "fixture", None

            with self.project_data(base) as (_, manifest), \
                 patch.object(expectation, "classify_many", fake_many), \
                 redirect_stdout(StringIO()):
                expectation.main(["--input", str(source), "--models", "custom:voice",
                                  "--output", str(output)])
                result = run_common.read_jsonl(output)[0]
                self.assertEqual(result["expectation_value"], 1)
                self.assertEqual(result["expectation_status"], "classified")
                self.assertEqual(list(result["expectation_models"]), ["custom:voice"])
                self.assertNotIn("ai_label", result)
                self.assertEqual(json.loads(manifest.read_text())["expectation"], str(output))

    def test_even_ties_and_unrated_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            rows = [{"pkg": "tie"}, {"pkg": "agree"}, {"pkg": "unknown"}]
            labels = [("very unlikely", "very unlikely", "very unlikely"),
                      ("very unlikely", "very unlikely", None),
                      ("very likely", "very unlikely", None),
                      ("very likely", "very unlikely", "very likely")]
            paths = {}
            for index, choices in enumerate(labels):
                model = f"model.{index}"
                path = base / f"{model}.jsonl"
                run_common.write_jsonl(path, [
                    expectation.make_result(row, model, BUCKETS.get(label), label,
                                            "fixture" if label else None,
                                            None if label else "invalid response")
                    for row, label in zip(rows, choices)
                ])
                paths[model] = path
            with patch.object(expectation, "record_expectation"):
                self.assertEqual(expectation.merge_models(rows, paths, list(paths), base / "four.jsonl"), 1)
                pair = dict(list(paths.items())[::2])
                self.assertEqual(expectation.merge_models(rows, pair, list(pair), base / "two.jsonl"), 1)
            for filename in ("four.jsonl", "two.jsonl"):
                results = run_common.read_jsonl(base / filename)
                self.assertEqual([row["expectation_value"] for row in results], [0.5, 0, None])
                self.assertEqual(results[-1]["expectation_status"], "unrated")

    def test_retry_failed_and_input_change_do_not_mix_checkpoints(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = self.source(base, ("app.one",))
            attempts = []

            def fake_many(rows, model, *_args, **_kwargs):
                for row in rows:
                    attempts.append(row["pkg"])
                    if len(attempts) == 1:
                        yield row, None, None, None, "invalid response"
                    else:
                        yield row, BUCKETS["very unlikely"], "very unlikely", "fixture", None

            with self.project_data(base) as (_, manifest), \
                 patch.object(expectation, "classify_many", fake_many), \
                 redirect_stdout(StringIO()):
                command = ["--input", str(source), "--models", "custom:model"]
                expectation.main(command)
                first = json.loads(manifest.read_text())
                self.assertIsNone(run_common.read_jsonl(Path(first["expectation"]))[0]["expectation_value"])
                expectation.main(command + ["--retry-failed"])
                second = json.loads(manifest.read_text())
                self.assertEqual(run_common.read_jsonl(Path(second["expectation"]))[0]["expectation_value"], 0)
                self.assertEqual(attempts, ["app.one", "app.one"])
                old_checkpoint = second["expectation_models"]["custom:model"]

                other = base / "other" / "sample.jsonl"
                run_common.write_jsonl(other, [{"pkg": "app.two"}])
                expectation.main(["--input", str(other), "--models", "custom:model"])
                third = json.loads(manifest.read_text())
                self.assertEqual(list(third["expectation_models"]), ["custom:model"])
                self.assertNotEqual(third["expectation_models"]["custom:model"], old_checkpoint)
                self.assertEqual(run_common.read_jsonl(Path(third["expectation"]))[0]["pkg"], "app.two")

    def test_model_names_and_misaligned_files_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            expectation.validate_models(["model", "model"])
        with self.assertRaisesRegex(ValueError, "slugs"):
            expectation.validate_models(["a-b", "a_b"])
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source_row = {"pkg": "app.one"}
            path = base / "wrong.jsonl"
            run_common.write_jsonl(path, [expectation.make_result(
                {"pkg": "other.app"}, "model", "0.0-0.1", "very unlikely", "fixture", None)])
            with self.assertRaisesRegex(ValueError, "mismatch"):
                expectation.merge_models([source_row], {"model": path}, ["model"], base / "final.jsonl")

    def test_seeded_requests_send_temperature_and_seed(self):
        bodies = []
        content = json.dumps({"bucket": "0.0-0.1", "label": "very unlikely",
                              "explanation": "No audio feature."})

        def fake_open(request, timeout):
            bodies.append(json.loads(request.data))
            return BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode())

        result = classify_expectation.classify_app(
            {"pkg": "app.one"}, "qwen3.8-flash-next", "https://example.test",
            "fixture", 0, open_url=fake_open, temperature=0.6, seed=42)
        self.assertEqual(result[1], "very unlikely")
        self.assertEqual(bodies[0]["model"], "qwen3.8-flash-next")
        self.assertEqual(bodies[0]["temperature"], 0.6)
        self.assertEqual(bodies[0]["seed"], 42)

    def test_repeated_models_have_positional_seeds_and_resumable_checkpoints(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = self.source(base, ("app.one",))
            requested = []

            def fake_many(rows, model, *_args, **kwargs):
                for row in rows:
                    requested.append((model, kwargs["temperature"], kwargs["seed"]))
                    yield row, BUCKETS["very unlikely"], "very unlikely", "fixture", None

            with self.project_data(base) as (data, manifest), \
                 patch.object(run_common, "ROOT", base), \
                 patch.object(expectation, "classify_many", fake_many), \
                 redirect_stdout(StringIO()):
                data.mkdir()
                command = ["--input", str(source), "--models",
                           "qwen3.8-flash-next", "qwen3.8-flash-next",
                           "--temperature", "0.6", "--seeds", "42", "43"]
                expectation.main(command)
                state = json.loads(manifest.read_text())
                names = state["expectation_active_models"]
                self.assertEqual(names, ["qwen3.8-flash-next@t0.6-seed42",
                                         "qwen3.8-flash-next@t0.6-seed43"])
                self.assertEqual(requested, [("qwen3.8-flash-next", 0.6, 42),
                                             ("qwen3.8-flash-next", 0.6, 43)])
                self.assertEqual(len({state["expectation_models"][name] for name in names}), 2)
                expectation.main(command)
                self.assertEqual(len(requested), 2)

        self.assertEqual([name for name, _, _ in expectation.build_model_runs(
            ["qwen3.8-flash-next", "qwen3.8-flash-next"], 0.6, [42, 42])],
            ["qwen3.8-flash-next@t0.6-seed42-run1",
             "qwen3.8-flash-next@t0.6-seed42-run2"])
        with self.assertRaisesRegex(ValueError, "one value per --models entry"):
            expectation.build_model_runs(["model.a", "model.b"], 0.6, [42])

    def test_local_token_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            private = Path(temporary)
            (private / "ollama.env").write_text("export OLLAMA_REMOTE_TOKEN_NO_BEAR='fixture-token'\n")
            with patch.object(run_common, "SECRETS", private), \
                 patch.dict(os.environ, {"OLLAMA_REMOTE_TOKEN_NO_BEAR": "",
                                      "OLLAMA_REMOTE_TOKEN": ""}):
                self.assertEqual(run_common.load_gateway_token(), "fixture-token")


if __name__ == "__main__":
    unittest.main()
