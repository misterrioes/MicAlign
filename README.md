# MicAlign

MicAlign combines the two run types stage by stage. PreFiltering, Sampling,
Expectation, Declaration, Observation, and DynamicCodeAnalysis are available.
The full-pipeline orchestrator starts at Sampling; run PreFiltering manually.

## Installation

Open a terminal in this project folder on Linux x86-64 and use Python 3.12:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
python3.12 -m venv .frida-venv
.frida-venv/bin/python -m pip install -r DynamicCodeAnalysis/frida-requirements.txt
.venv/bin/python -m pip check
.frida-venv/bin/python -m pip check
```

The root requirements contain the direct Python packages needed by completed
stages, including Declaration's policy crawler, Observation's APK scanner,
and DynamicCodeAnalysis's MobileRun client. Frida's CLI is installed in its
own local environment because its WebSockets dependency conflicts with
MobileRun's server dependencies. Direct packages have exact versions; the
separate main and Frida constraint files pin their resolved dependencies to
the tested Python 3.12 environments. The bundled ADB and apkeep executables
target Linux x86-64.
Each stage also has its own README and requirements file. PreFiltering,
Sampling, and Expectation use only the standard library, so their runners can
also run with `python3`.

`Secrets/` holds local credentials for pipeline use. Only its README and
`.gitignore` belong in Git; do not upload credential files, including in a
manual GitHub upload. Keep the directory and private files owner-only. See
`Secrets/README.md` for the file list and each file's purpose. Expectation
and Declaration read the gateway token from the environment or a locally
supplied `Secrets/ollama.env`. No stage reads credentials from sibling
project folders.

Observation also needs GNU `readelf` and `c++filt` from the system binutils
package. On Debian or Ubuntu, install them and verify they are available:

```bash
sudo apt install binutils
command -v readelf
command -v c++filt
```

The Observation folder includes the Linux x86-64 apkeep executable. Its
Google Play credentials are in the local `Secrets/apkeep.ini`. To install only
Observation's Python dependencies, use
`.venv/bin/python -m pip install -r Observation/requirements.txt`.

DynamicCodeAnalysis includes a Linux x86-64 ADB executable. Supply its
MobileRun config, ADB authorization key, and tester credentials locally in
`Secrets/` before running the stage. The prepared Android device needs Google
Play, root, and a compatible `frida-server` at
`/data/local/tmp/frida-server`; the runner starts it through
`su` when necessary. To install only this stage's Python packages, run
`.venv/bin/python -m pip install -r DynamicCodeAnalysis/requirements.txt`.
Install Frida separately with
`.frida-venv/bin/python -m pip install -r DynamicCodeAnalysis/frida-requirements.txt`.

## Configure a fresh clone

The tracked examples contain placeholders only. Copy them to the ignored local
paths, then replace the gateway URL, model, device serial, and credentials with
values for your own environment:

    cp -n orchestrator_config.example.json orchestrator_config.json
    cp -n config-examples/apkeep.ini.example Secrets/apkeep.ini
    cp -n config-examples/ollama.env.example Secrets/ollama.env
    cp -n config-examples/mobilerun_config.yaml.example Secrets/mobilerun_config.yaml
    cp -n config-examples/dynamic_analysis_credentials.json.example Secrets/dynamic_analysis_credentials.json
    chmod 700 Secrets
    chmod 600 Secrets/apkeep.ini Secrets/ollama.env Secrets/mobilerun_config.yaml Secrets/dynamic_analysis_credentials.json

The orchestrator uses orchestrator_config.json by default. Change its
expectation.api_url and dynamic.device before a live run. The same gateway
also needs a token in Secrets/ollama.env; MobileRun reads its own
Secrets/mobilerun_config.yaml. See Secrets/README.md for each file's format.
Prepare and verify the rooted Android device using
DynamicCodeAnalysis/README.md before running dynamic analysis. The
orchestrator's initial smoke test makes live model, APK, and device calls.

## Full pipeline

First generate a filtered metadata JSONL with PreFiltering as described below.
Then run the full pipeline with an input containing more rows than the
configured sample size (600 by default):

```bash
.venv/bin/python orchestrate.py --input PreFiltering/metadata-2024-12-12_filtered.jsonl
```

To start from an existing sample, including the bundled 600-app example:

```bash
.venv/bin/python orchestrate.py --input data/sample_random_n600_seed44.jsonl --skipSampling
```

`--input` is required and must be an existing local `.jsonl` file. Every line
must be a JSON object with a unique, valid `pkg` and a nonempty UTF-8 base64
`label`. The current stages treat `description` and `privacyPolicy` as
optional; Expectation uses the description when present. Blank lines and
malformed rows are rejected before work starts. With Sampling enabled,
`sampling.size` must be **strictly smaller** than the input row count. With
`--skipSampling`, the input is treated as the sample and checked with the same
row rules.

The default `--mode filter` selects candidates progressively: Declaration
requires zero expectation value, Observation requires zero expectation and
declaration values, and DynamicCodeAnalysis additionally requires completed
Observation with zero static and native evidence. `--mode analysis` runs
Declaration and Observation on the whole sample; DynamicCodeAnalysis still
selects apps with zero static and native evidence, as its stage-level analysis
mode does. Both modes retain the full cohort in their final JSONL.

Edit `orchestrator_config.json` to change stage runner settings, or pass
`--config PATH` for another JSON config. It contains the current stage defaults,
including model names, sampling size and seed, timeouts, worker counts, retry
settings, device, dynamic exploration steps, and optional output paths. Keep all five sections and their
keys. Relative paths in a config resolve against that config file's directory.
Stage input and mode settings come from the orchestrator; the stage-level
`prepare-only` controls are unavailable because they stop the pipeline.
Declaration's `retry-declAnaOnly` is a standalone checkpoint recovery command,
so it is also excluded from a fresh full-pipeline run.

Before processing the full cohort, the orchestrator checks the config and
local prerequisites, then makes **live** calls for the first input app through
Expectation, Declaration, Observation, and DynamicCodeAnalysis. It forces this
one-app test through all analysis paths so filter selection cannot skip a
stage. The test can download an APK and install, explore, and remove the app
on the configured Android device. If Sampling is enabled, it is also checked
on a two-row input. A failed test stops the full run and leaves its logs in
the run directory. The dynamic smoke test uses at most 10 exploration steps;
reaching that exact cap counts as a smoke pass only when installation, Frida,
and uninstall succeeded. The full run uses `dynamic.explore_steps` (120 by
default) and retains the stage's actual exploration status.

Each run has an isolated directory under `data/orchestrator_runs/`, named from
the input contents, mode, sampling choice, and config. It contains the output
JSONLs, stage checkpoints, `state.json`, an append-only
`logs/orchestrator.log`, stage attempt logs, and separate smoke-test logs.
The final output path is printed on success. Explicit output paths in the
config can place final stage results elsewhere; they must not already belong
to another run.

After an interruption, repeat the same command with `--resume`:

```bash
.venv/bin/python orchestrate.py --input PreFiltering/metadata-2024-12-12_filtered.jsonl --resume
```

Resume requires the same input contents, mode, sampling choice, and config.
It reruns the live smoke test, verifies completed outputs, skips completed
stages, and lets the interrupted stage use its checkpoints. A prior completed
Sampling output is verified and reused. Starting the same run again without
`--resume` is rejected. Stage retry options control whether previously
recorded per-app failures are retried.

## Stages

`PreFiltering/` contains the filter. The full raw metadata is restricted:
request access from the maintainer at philipp.trilk@live.de and place the
obtained file at `PreFiltering/metadata-2024-12-12.jsonl`. Run
`python3 PreFiltering/filter_apps.py PreFiltering/metadata-2024-12-12.jsonl`
to generate `PreFiltering/metadata-2024-12-12_filtered.jsonl`. The raw file,
filtered file, reusable Play Store cache, and per-run log are local files
excluded from Git. See `PreFiltering/README.md` for filter options. Sampling
uses the filtered file by default; it does not rerun PreFiltering.

The repository includes `data/sample_random_n600_seed44.jsonl` as a 600-app
example. Other files in `data/`, including `run_manifest.json`, are local
run outputs excluded from Git. A fresh clone therefore has no recorded stage
handoffs. To classify the included sample directly, pass it as input:

```bash
python3 Expectation/run.py --input data/sample_random_n600_seed44.jsonl
```

From this folder, draw the default 600-app sample with seed 42:

```bash
python3 Sampling/run.py
```

The result is `data/sample_random_n600_seed42.jsonl`, and Sampling creates a
local run manifest. Running the same command again refuses to overwrite an
existing output.
Manifest entries for files inside MicAlign use
relative paths, so the folder can be moved without breaking stage handoffs.
Choose a different cohort or source with:

```bash
python3 Sampling/run.py --input PreFiltering/metadata-2024-12-12_filtered.jsonl --size 5000 --seed 43
```

`--output` chooses another result path. Sampling preserves the selected JSONL
lines and their source order. It refuses to overwrite an existing output; use
a different seed or output path to draw another sample. Running Sampling again
clears later-stage entries from the manifest. The standalone
`Sampling/sample_jsonl.py` command remains available, but does not update the
pipeline manifest.

After running Sampling, run Expectation on the recorded sample with the
default three models:

```bash
python3 Expectation/run.py
```

For a new 600-app sample with seed 45 followed by the default three-model
Expectation run, use these commands from this folder:

```bash
python3 Sampling/run.py --size 600 --seed 45
python3 Expectation/run.py
```

Choose one or more distinct models with `--models`, and use `--input` to run
on another JSONL without a Sampling manifest. `--output` controls the final
consensus file. Every row is classified for every selected model; the final
file retains every input app. Run `python3 Expectation/run.py --help`
for retry and request options. See `Expectation/README.md` for the
result fields, tie rule, and standalone classifier.

After Expectation finishes, run Declaration for every input app (the default):

```bash
.venv/bin/python Declaration/run.py
```

To analyze only apps with `expectation_value == 0`, use
`.venv/bin/python Declaration/run.py --mode pipeline`. Both modes retain the
full cohort in their final JSONL. See `Declaration/README.md` for retries,
checkpoints, browser and PDF prerequisites, and standalone helpers.

After Declaration, run Observation for every row (the default):

```bash
.venv/bin/python Observation/run.py
```

To scan only apps whose expectation and declaration values are both numeric
zero, run `.venv/bin/python Observation/run.py --mode pipeline`. Both modes
write full-cohort results in `data/`. See `Observation/README.md` for local APK
use, retries, checkpoints, and per-app helpers.

Run DynamicCodeAnalysis on every row of an explicit JSONL (the default mode):

```bash
.venv/bin/python DynamicCodeAnalysis/run.py --input data/my_apps.jsonl
```

For only completed Observation rows with numeric zero static and native
evidence, use `.venv/bin/python DynamicCodeAnalysis/run.py --mode analysis`.
For those rows that also have numeric zero expectation and declaration values,
use `.venv/bin/python DynamicCodeAnalysis/run.py --mode pipeline`. These two
modes use the recorded Observation result unless `--input` is supplied. Every
mode preserves all input rows in its final result. Input rows need unique `pkg`
values and base64-encoded `label` values for Play Store installation. See
`DynamicCodeAnalysis/README.md` for the device setup, retries, output fields,
and standalone commands.

PreFiltering can be run separately using
`python3 PreFiltering/filter_apps.py INPUT`. Its options are in
`PreFiltering/README.md`; Sampling is described in
`Sampling/README.md`.

Run all offline checks with:

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
```
