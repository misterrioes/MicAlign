# DynamicCodeAnalysis

Run these commands from inside `MicAlign`. This stage installs each selected app
from Google Play, verifies its installer, explores it with MobileRun and Frida
microphone hooks, checks the `RECORD_AUDIO` grant, uninstalls it, and saves a
checkpoint after each app. It preserves all input rows in the final JSONL.

## Installation

Use Python 3.12 and the project environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
python3 -m venv .frida-venv
.frida-venv/bin/python -m pip install -r DynamicCodeAnalysis/frida-requirements.txt
```

To install this stage's Python packages alone, use
`.venv/bin/python -m pip install -r DynamicCodeAnalysis/requirements.txt`.
`DynamicCodeAnalysis/constraints.txt` pins the transitive versions from the
working source environment so a fresh install resolves consistently.
The host ADB executable is bundled at `DynamicCodeAnalysis/tools/adb`. The
Python installation creates local `mobilerun` and `frida` launchers in
`.venv/bin` and `.frida-venv/bin`, respectively. Frida uses a separate local
environment because its WebSockets requirement conflicts with MobileRun's
server dependencies. Their configuration, the ADB authorization key, and tester
credentials are read from local files in `Secrets/`; see `Secrets/README.md`
for the required files. Do not upload credential files. The Android device must
have Google Play, root access, and a Frida server compatible with the local
Frida client at `/data/local/tmp/frida-server`; the runner starts it through
`su` when needed. The default serial is `9A251FFAZ00CZ6`; use `--device` for
another device.

## Modes

| Mode | Selected rows | Input |
| --- | --- | --- |
| `all` (default) | Every row | Explicit `--input` required |
| `analysis` | `observation_status == "ok"` and numeric zero static and native evidence | `--input` or recorded Observation result |
| `pipeline` | Analysis selection plus numeric zero expectation and declaration values | `--input` or recorded Observation result |

Missing, null, and boolean evidence values do not count as numeric zero. Input
rows need a unique `pkg` and a base64-encoded `label` for Play Store
installation; rows with an unusable label are retained with a failure status.
For example, run the default mode on a local app JSONL with:

```bash
.venv/bin/python DynamicCodeAnalysis/run.py --input data/my_apps.jsonl
```

Run after Observation using the recorded input:

```bash
.venv/bin/python DynamicCodeAnalysis/run.py --mode analysis
.venv/bin/python DynamicCodeAnalysis/run.py --mode pipeline
```

`--prepare-only` writes the selected candidate JSONL without contacting the
device. Add `--output` to set the final full-cohort path. Default filenames
include the mode and input hash; candidate checkpoints and logs are kept
separate by mode and input. `--retries` defaults to two additional attempts.
`--resume-mode untouched` skips already attempted apps; `include-failed`
retries failed apps; `retry-transient` retries failures with specific ADB,
Frida, network, or Android service evidence. Completed explorations with
transient permission or cleanup errors recheck only those steps.

The final JSONL adds `dynamic_audio_evidence` from the checked microphone
permission, Frida hook fields, `dynamicRunStatus`, and `observation_value`.
Permission evidence indicates a granted permission, not confirmed recording.
`observation_value` is `1` for positive static, native, permission, or hook
evidence; it is `0` only after a completed static and dynamic analysis with
all indicators negative; otherwise it is null. Unselected rows get
`dynamicRunStatus: "not_required"` and `dynamicSkipReason`.

The coordinator and individual helpers remain runnable:

```bash
.venv/bin/python DynamicCodeAnalysis/run_dynamic_analysis.py --help
.venv/bin/python DynamicCodeAnalysis/install_app.py --help
.venv/bin/python DynamicCodeAnalysis/explore_app.py --help
.venv/bin/python DynamicCodeAnalysis/explore_preinstalled_apps.py --help
```

The coordinator supports `--package`, `--limit`, step and timeout controls,
credential overrides, and a candidate JSONL. Its default input is the last
`--prepare-only` candidate file under `DynamicCodeAnalysis/work/`. The legacy
installed-app explorer remains available for apps already on the device.
Run offline checks with:

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_dynamic_*.py'
```
