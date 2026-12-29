# DynamicCodeAnalysis

Run these commands from inside `MicAlign`. This stage installs each selected app
from Google Play, verifies its installer, explores it with MobileRun and Frida
microphone hooks, checks the `RECORD_AUDIO` grant, uninstalls it, and saves a
checkpoint after each app. It preserves all input rows in the final JSONL.

## Installation

Use Python 3.12 and the project environment:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
python3.12 -m venv .frida-venv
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

## Prepare and verify the Android device

Use a rooted Android device with Google Play installed and signed in to a
dedicated test account. Enable Developer options and USB debugging, connect
the device, unlock it, and accept its RSA debugging prompt. Android's
instructions are at https://developer.android.com/tools/adb.

From the MicAlign directory, generate the repository-local ADB key pair once
on a fresh clone. Never regenerate it over a key already authorized by the
device. The runtime sets ADB_VENDOR_KEYS to this key automatically:

    DynamicCodeAnalysis/tools/adb keygen Secrets/adbkey
    chmod 600 Secrets/adbkey
    export ADB_VENDOR_KEYS="$PWD/Secrets/adbkey"
    DynamicCodeAnalysis/tools/adb devices -l

Choose the serial shown with status device, set SERIAL to that value, and put
the same value in orchestrator_config.json as dynamic.device. Check root access
and Google Play before installing any test app:

    export SERIAL=REPLACE_WITH_ADB_SERIAL
    DynamicCodeAnalysis/tools/adb -s "$SERIAL" shell su -c id
    DynamicCodeAnalysis/tools/adb -s "$SERIAL" shell pm path com.android.vending

The root check must show uid 0. Install a frida-server build for the device's
CPU architecture whose version exactly matches the local Frida client.
Download it from https://github.com/frida/frida/releases, decompress it, and
push the resulting executable to the path required by the runner. Frida's
Android setup guide is at https://frida.re/docs/android/.

    DynamicCodeAnalysis/tools/adb -s "$SERIAL" shell getprop ro.product.cpu.abilist
    .frida-venv/bin/frida --version
    DynamicCodeAnalysis/tools/adb -s "$SERIAL" push /path/to/frida-server /data/local/tmp/frida-server
    DynamicCodeAnalysis/tools/adb -s "$SERIAL" shell chmod 755 /data/local/tmp/frida-server
    DynamicCodeAnalysis/tools/adb -s "$SERIAL" shell su -c '/data/local/tmp/frida-server >/dev/null 2>&1 &'
    .frida-venv/bin/frida-ps -D "$SERIAL"

The runner starts an installed server through su when it is not already
running. A missing or mismatched server is a setup failure, not a negative
microphone observation.

Copy config-examples/mobilerun_config.yaml.example to the ignored
Secrets/mobilerun_config.yaml as described in the root README. Set its
OpenAI-compatible model, base URL, and API key for your authorized gateway.
The runner sets MOBILERUN_CONFIG to this file and uses the local Mobilerun
launcher. These checks verify the local launchers and required paths without
running an app:

    .venv/bin/mobilerun --version
    PYTHONPATH=DynamicCodeAnalysis .venv/bin/python -c 'from runtime_paths import validate_runtime; validate_runtime()'

The path check does not verify gateway access. Supply the ignored
Secrets/dynamic_google_password only if Google sign-in requires it, and use
Secrets/dynamic_analysis_credentials.json for app-specific test accounts.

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
