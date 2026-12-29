# App metadata filter

## Obtaining the source dataset

The full 2024-12-12 Android app metadata snapshot is restricted and is not
distributed in Git. Request access from the maintainer at
philipp.trilk@live.de, then place
the received UTF-8 JSONL file at
PreFiltering/metadata-2024-12-12.jsonl. Each nonblank line must be a JSON
object. The standard filter uses pkg, permissions (including the Microphone
category), sdk.target, downloads, and availableInDe. Downstream stages also
require unique valid pkg values and nonempty base64-encoded app labels.
Keep the raw file and the filtered output local; both are ignored by Git.

The repository's data/sample_random_n600_seed44.jsonl permits a direct
Expectation run without the restricted source. Recreating a new random
sample or rerunning the full prefilter requires the source snapshot.

PreFiltering uses only Python's standard library. Its `requirements.txt` has
no third-party packages. From this project folder, create the environment
once and install this stage's requirements:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r PreFiltering/requirements.txt
```

Run the filter with all standard steps enabled:

```bash
.venv/bin/python PreFiltering/filter_apps.py PreFiltering/metadata-2024-12-12.jsonl
```

The output defaults to `PreFiltering/metadata-2024-12-12_filtered.jsonl`.
The filtered file and Play Store cache are local outputs and are not included
in Git. Rerunning the filter replaces its output but leaves the input
unchanged. It reads one JSONL row at a time, so it does not load the full
metadata file into memory.

Use `--no-microphone`, `--no-target-sdk`, `--no-downloads`, `--no-available-in-de`, `--no-indian-duplicates`, or `--no-playstore` to turn off individual standard steps. Add `--free-only` and/or `--draw-over-other-apps` for the optional filters. Use `-o PATH` to choose the output path.

Google Play results are stored in `<output>.playstore_cache.jsonl`. A cached result is reused while it is less than 120 days old; once it reaches 120 days, the package is checked again. The current run's checks are recorded in `<output>.playstore_log.jsonl`. Confirmed unavailable apps are removed. Apps with ambiguous results or request errors are kept and counted as `playstore_unknown`.

The Play Store settings default to a 1 second delay after each live check, a 20 second request timeout, and 3 retries. Change them with `--delay-seconds`, `--timeout-seconds`, and `--max-retries`. Use `--help` for all options.

Run the offline checks with
`python3 -m unittest discover -s tests -p 'test_pre_filtering.py'`.
