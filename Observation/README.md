# Observation

Run all commands from the **MicAlign project folder**. Observation reads the
Declaration JSONL recorded in `data/run_manifest.json` by default, or a file
given with `--input`. It scans APKs for Java microphone calls and native audio
indicators, then writes a full-cohort JSONL in `data/`.

## Installation

Use Python 3.12 and install this stage's Python dependencies locally:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r Observation/requirements.txt
```

The native scanner calls GNU `readelf` and `c++filt` from the system. Install
your distribution's binutils package; on Debian or Ubuntu:

```bash
sudo apt install binutils
command -v readelf
command -v c++filt
```

The included `Observation/tools/apkeep-x86_64-unknown-linux-gnu` downloads
APKs on Linux x86-64. Downloads use `Secrets/apkeep.ini` **inside MicAlign**.
That file must contain a `[google]` section with `email` and `aas_token`.
The credentials are not needed for `--local-only` when the APKs are already
in `apks/`. No sibling project tools, data, or virtual environment are used.

## Run the stage

The default `analysis` mode examines **every Declaration row**:

```bash
.venv/bin/python Observation/run.py
```

The `pipeline` mode examines only rows where both `expectation_value` and
`declaration_value` are explicit numeric zero values:

```bash
.venv/bin/python Observation/run.py --mode pipeline
```

Both modes retain every input app in the output and record the result in
`data/run_manifest.json`. In pipeline mode, unselected rows have
`observation_status: "skipped"`, `status: "not_selected"`, and null Java and
native evidence. Known Play Store 404 listings are skipped by the batch
coordinator. Mode and source-content hash distinguish outputs and checkpoints.
An interrupted run resumes from checkpoints; `--retry-all` retries saved
failures. `--processes` sets parallel app workers (default 1).

Use `--local-only` for APKs in `apks/`, `--split-apks` to request split
bundles, and `--worker-timeout` to limit each worker. `--input`, `--output`,
`--apk-directory`, `--functions`, `--apkeep`, and `--apkeep-ini` override
defaults. `--batch-output` chooses the selected-app result file in pipeline
mode. By default, final and batch JSONL files are in `data/`; resumable work
and logs are in `Observation/work/`.

## Per-app helpers

Prepare the selected input without scanning or changing the manifest:

```bash
.venv/bin/python Observation/run.py --mode pipeline --prepare-only
```

This writes `Observation/work/selected_input.jsonl`, the default input for
the per-app helpers. Replace `com.example.app` with a package in that file:

```bash
.venv/bin/python Observation/downloadAPKS.py com.example.app
.venv/bin/python Observation/scanFunctionReferences.py com.example.app
.venv/bin/python Observation/nativeAnalysis.py com.example.app --scan-result Observation/results/com.example.app/scan.json
.venv/bin/python Observation/pipeline.py com.example.app
```

The helpers save handoffs under `Observation/results/PACKAGE/`; the pipeline
cleans downloaded APKs after processing. Native analysis also runs without
`--scan-result`. The planned Dynamic stage selects rows with zero Java and
native evidence directly from the full-cohort Observation output.

The JNI rerun command is available for older results without JNI candidate
fields. It writes a separate `*_jni_rerun.jsonl` full-cohort file and does not
change the source result:

```bash
.venv/bin/python Observation/run.py rerun-native-jni --dry-run
.venv/bin/python Observation/run.py rerun-native-jni
```

Run offline checks from MicAlign with:

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_observation_*.py' -v
```
