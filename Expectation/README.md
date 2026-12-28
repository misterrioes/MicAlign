# Expectation

Expectation classifies every non-empty row of its input with each selected
model, then writes one full-cohort consensus JSONL. It uses only Python's
standard library; its `requirements.txt` has no third-party packages.

From this project folder, create the environment and install this
stage's requirements:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r Expectation/requirements.txt
```

The runner reads an Ollama gateway token from the environment or a locally
supplied `Secrets/ollama.env`. Only the Secrets documentation is included in
Git; keep credential files private. The gateway must be
reachable to classify new rows.

Run the three default models on the sample recorded by Sampling:

```bash
.venv/bin/python Expectation/run.py
```

Select model runs with `--models`, including just one model. Repeat a name to
run that model more than once:

```bash
.venv/bin/python Expectation/run.py --models gemma4:31b
.venv/bin/python Expectation/run.py --models gemma4:31b qwen3.8-flash-next
```

Run the same model three times on the Sampling output with temperature 0.6
and seeds 42, 43, and 44:

```bash
.venv/bin/python Expectation/run.py \
  --models qwen3.8-flash-next qwen3.8-flash-next qwen3.8-flash-next \
  --temperature 0.6 --seeds 42 43 44
```

`--seeds` is optional. When supplied, it must have exactly one value for each
`--models` entry, in the same order. Repeated seed values are allowed. Each
run gets its own checkpoint and log; identical model/seed combinations also
receive distinct run numbers. The final JSONL contains the median consensus,
and rerunning the same command resumes completed rows.

For different models, seeds follow the same left-to-right order as `--models`:

```bash
.venv/bin/python Expectation/run.py \
  --models qwen3.8-flash-next gpt-oss:20b \
  --temperature 0.6 --seeds 42 43
```

Use `--input PATH` to run independently on another JSONL, and `--output PATH`
for the final consensus file. Model checkpoints and the default final output
are in `data/`; their names identify the input content and models.
Each model checkpoint retains its original `ai_bucket`, `ai_label`, and
`expectation_model` fields. The final file always has `expectation_models`,
`expectation_value`, and `expectation_status`, even for one model. It retains
all input apps in order. With an even number of models, different middle
ratings resolve to `0.5`; if any model is unrated, the result is null.

Rerunning resumes completed rows in each model file. Use `--retry-failed` to
revisit saved unrated rows. `--workers`, `--timeout`, `--retries`, and
`--api-url` configure requests. `--log-file` is available with exactly one
model run; otherwise each run gets a separate log in `Expectation/work/logs/`.
The runner records the selected models and final file in the manifest.

`classify_expectation.py` remains a standalone single-model classifier and
accepts `--temperature` and `--seed`. Give each standalone seeded run a
different `--output` path.
Run offline checks from MicAlign with
`python3 -m unittest discover -s tests -p 'test_expectation.py'`.
