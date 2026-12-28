"""Draw a reproducible random sample from MicAlign's filtered metadata."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_common import DATA, record_stage, stage_input
if __package__:
    from .sample_jsonl import sample_jsonl
else:
    from sample_jsonl import sample_jsonl


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="default: PreFiltering/metadata-2024-12-12_filtered.jsonl")
    parser.add_argument("--output", type=Path, help="default: data/sample_random_n<size>_seed<seed>.jsonl")
    parser.add_argument("--size", type=int, default=600)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    source = stage_input("sampling", args.input)
    output = args.output or DATA / f"sample_random_n{args.size}_seed{args.seed}.jsonl"
    DATA.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    population = sample_jsonl(source, output, args.size, args.seed)
    record_stage("sampling", output)
    print(f"Sampled {args.size} of {population} apps into {output}")


if __name__ == "__main__":
    main()
