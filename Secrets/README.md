# MicAlign secrets

This directory is for private credentials used by MicAlign stages. Keep the
directory owner-only (`0700`) and the credential files owner-only (`0600`).
Only this README and the directory's `.gitignore` are intended for Git. Keep
all credential files local; do not include them in a manual GitHub upload.

| File | Used for |
| --- | --- |
| `apkeep.ini` | Google Play downloads through apkeep |
| `ollama.env` | TU Berlin Ollama gateway tokens |
| `dynamic_analysis_credentials.json` | Stable app-specific test accounts |
| `dynamic_google_password` | Tester Google account password for dynamic analysis |
| `mobilerun_config.yaml` | Local MobileRun model and gateway configuration |
| `adbkey`, `adbkey.pub` | ADB authorization key pair for the prepared device |

## Start from the checked-in examples

The files in config-examples/ contain placeholders or an empty account map.
Copy them to this ignored directory without overwriting existing local
credentials:

    cp -n config-examples/apkeep.ini.example Secrets/apkeep.ini
    cp -n config-examples/ollama.env.example Secrets/ollama.env
    cp -n config-examples/mobilerun_config.yaml.example Secrets/mobilerun_config.yaml
    cp -n config-examples/dynamic_analysis_credentials.json.example Secrets/dynamic_analysis_credentials.json
    chmod 700 Secrets
    chmod 600 Secrets/apkeep.ini Secrets/ollama.env Secrets/mobilerun_config.yaml Secrets/dynamic_analysis_credentials.json

Replace every REPLACE_WITH value before a live run. Obtain the Google Play
AAS token for your own account using apkeep's documented Google Play
procedure: https://github.com/EFForg/apkeep/blob/master/USAGE-google-play.md.
Generate the ADB key pair locally using the device setup steps in
DynamicCodeAnalysis/README.md; no key example is distributed.

## File formats

All values below are placeholders. Create the files locally and replace the
placeholders with credentials for your own accounts and services.

`apkeep.ini` is an INI file. Observation requires these two entries:

```ini
[google]
email = <GOOGLE_PLAY_ACCOUNT_EMAIL>
aas_token = <GOOGLE_PLAY_AAS_TOKEN>
```

`ollama.env` contains a shell assignment. Either
`OLLAMA_REMOTE_TOKEN_NO_BEAR` or `OLLAMA_REMOTE_TOKEN` is accepted:

```bash
export OLLAMA_REMOTE_TOKEN_NO_BEAR='<GATEWAY_TOKEN>'
```

`dynamic_analysis_credentials.json` is a JSON object keyed by Android package
name. Each stored app account has string `email`, `username`, and `password`
fields:

```json
{
  "com.example.app": {
    "email": "<APP_TEST_EMAIL>",
    "username": "<APP_TEST_USERNAME>",
    "password": "<APP_TEST_PASSWORD>"
  }
}
```

You can start with `{}` or leave this file absent; the dynamic runner creates
and saves app-specific credentials as needed. Keep it owner-readable only.

`dynamic_google_password` is a plain-text file containing only the password
for the tester Google account used by the dynamic runner. Do not add a variable
name or quotes. A final newline is allowed. The file may be absent if Google
sign-in will not require a password.

```text
<TESTER_GOOGLE_ACCOUNT_PASSWORD>
```

`mobilerun_config.yaml` is a MobileRun YAML configuration. For the pinned
MobileRun version, this is a minimal OpenAI-compatible gateway shape; replace
the model, URL, and token placeholders with your own values:

```yaml
_version: 7
llm_profiles:
  manager: &gateway_profile
    provider: OpenAILike
    model: "<MODEL_ID>"
    base_url: "https://<GATEWAY_HOST>/v1"
    kwargs:
      api_key: "<GATEWAY_TOKEN>"
  executor: *gateway_profile
  fast_agent: *gateway_profile
  app_opener: *gateway_profile
  structured_output: *gateway_profile
```

Other providers need their corresponding MobileRun profile settings. The
installed package includes a fuller `mobilerun/config_example.yaml` reference.
MobileRun reads this YAML file separately from `ollama.env`.

`adbkey` and `adbkey.pub` are an ADB-generated private/public key pair for the
prepared Android device. Keep the matching pair together; do not make up their
contents or publish either file.

From the project root, load the gateway tokens into your current shell with:

```bash
source Secrets/ollama.env
```

Expectation and Declaration read `ollama.env` directly when the token is not in the
environment. Observation uses `apkeep.ini` for Google Play APK downloads.
DynamicCodeAnalysis reads its MobileRun config, ADB key, and tester credentials
from this directory. Supply these files locally before running the relevant
stages. If you maintain copies elsewhere, update the MicAlign copy when those
credentials change.
