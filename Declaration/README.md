# Declaration

Run all commands from the **MicAlign project folder**. Declaration uses the
Expectation JSONL recorded in `data/run_manifest.json` by default, or a file
given with `--input`. It crawls Play Store privacy policy links, rates
successfully crawled policies, and writes a full-cohort JSONL to `data/`.

Create the project environment and install this stage's Python dependencies:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r Declaration/requirements.txt
```

The crawler uses Firefox and geckodriver for its optional browser fallback.
Install Firefox and a compatible geckodriver through your Linux distribution,
or allow Selenium Manager to obtain the driver. PDF policies need Poppler's
`pdftotext` command. Check availability with `command -v firefox` and
`command -v pdftotext`. If Firefox is unavailable, use `--no-browser` to
disable browser fallback. The policy model uses a gateway token from the
environment or a locally supplied `Secrets/ollama.env`.

The default `analysis` mode processes **every input row**:

```bash
.venv/bin/python Declaration/run.py
```

The `pipeline` mode processes only rows with a numeric `expectation_value` of
zero. Other rows remain in the final file with `declaration_status: "skipped"`
and `declaration_value: null`:

```bash
.venv/bin/python Declaration/run.py --mode pipeline
```

Both modes retain every input app in its original order. `--model` defaults to
`gemma4:31b`; `--retry-model` is used only after the primary model exhausts
its validation corrections. The crawler runs sequentially. `--processes N`
sets the number of parallel policy ratings. `--output` sets the final JSONL
path. `--APITimeout SECONDS` (also `--api-timeout`) sets the time allowed for
each model API request; the default is 120 seconds. It does not change crawler
timeouts or the delay between model retries. `--chunk-size N` (also
`--ChunkSize`) limits each model request to N characters of extracted policy
text; the default is 20,000 characters. Smaller chunks may require more model
requests per policy. `--stream` requests a streamed model response and writes
live metadata events to a `*_server_calls_stream_progress.jsonl` file beside
the normal server-call log. `request_started` means a call was attempted;
`response_headers`, `first_frame`, and `content_received` show progressively
more evidence that the gateway and model are responding. The progress log does
not include policy text or generated answer text. With streaming, `--APITimeout`
limits how long the client waits for the next bytes, not the total time spent
receiving a response. For example:

```bash
.venv/bin/python Declaration/run.py --model gemma4:31b --APITimeout 300 --chunk-size 8000 --stream
```

Run `python3 Declaration/run.py --help` for all options.

Mode and input-content hash separate the selected input, crawl output, rating
checkpoint, and work logs. Rerunning the same mode and input resumes them.
Use `--retry-failed` to retry saved crawl and model failures,
`--retry-declAnaOnly` to retry policy ratings from saved crawl output, or
`--force-crawl` to fetch policies anew. The final JSONL and manifest entry
are written only after merging the complete input cohort. A reached policy
URL that cannot yield a usable policy gets the documented `undeclared`
fallback; store listing failures, package timeouts, and model errors remain
unknown.

The standalone `minimal_policy_crawler.py` and `privacy_policy_analysis.py`
helpers accept explicit input paths.
Run the offline checks with:

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_declaration_*.py'
```
