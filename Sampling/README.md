# Sampling

Sampling uses only the Python standard library; its `requirements.txt` has no
third-party packages. From this project folder, create the environment
and install this stage's requirements:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r Sampling/requirements.txt
```

Draw the default 600-app sample with seed 42:

```bash
.venv/bin/python Sampling/run.py
```

The default input is the locally generated
`PreFiltering/metadata-2024-12-12_filtered.jsonl`; see
`PreFiltering/README.md` for how to obtain the restricted raw metadata and
generate it. The result is `data/sample_random_n600_seed42.jsonl`, recorded
under `sampling` in a local `data/run_manifest.json`. The repository includes
`data/sample_random_n600_seed44.jsonl`, but no manifest. To sample a different
file or cohort:

```bash
.venv/bin/python Sampling/run.py --input PreFiltering/metadata-2024-12-12_filtered.jsonl --size 5000 --seed 43
```

To reproduce the included seed-44 cohort locally, run
`python3 Sampling/run.py --size 600 --seed 44 --output data/reproduced_seed44.jsonl`
from this folder after generating the filtered metadata. The default
seed-44 output already exists and will not be overwritten.

Use `--output` for a custom result path. The stage refuses to overwrite an
existing file. The standalone `sample_jsonl.py` utility also works, but does
not update the pipeline manifest. Run its offline checks with
`python3 -m unittest discover -s tests -p 'test_sampling.py'`.
