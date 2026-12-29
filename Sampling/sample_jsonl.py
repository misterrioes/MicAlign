#!/usr/bin/env python3
"""Draw a reproducible random sample of non-empty JSONL rows."""

import argparse
import os
import random
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from run_common import DATA, FILTERED_METADATA as SOURCE


def sample_jsonl(source: Path, destination: Path, size: int, seed: int) -> int:
    """Sample rows uniformly without replacement, preserving their text and order."""
    if size < 1:
        raise ValueError("sample size must be at least 1")
    if source.resolve() == destination.resolve():
        raise ValueError("input and output paths must differ")
    if destination.exists():
        raise FileExistsError(f"output already exists: {destination}")

    rng = random.Random(seed)
    selected = []
    count = 0
    with source.open("rb") as input_file:
        for line in input_file:
            if not line.strip():
                continue
            count += 1
            if count <= size:
                selected.append((count, line))
            else:
                slot = rng.randrange(count)
                if slot < size:
                    selected[slot] = (count, line)

    if size > count:
        raise ValueError(f"sample size {size} exceeds the {count} non-empty input rows")

    selected.sort(key=lambda item: item[0])
    staged = None
    try:
        with tempfile.NamedTemporaryFile("wb", dir=destination.parent,
                                         prefix=f".{destination.name}.",
                                         delete=False) as output_file:
            staged = Path(output_file.name)
            for _, line in selected:
                output_file.write(line if line.endswith(b"\n") else line + b"\n")
            output_file.flush()
            os.fsync(output_file.fileno())
        os.link(staged, destination)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("size", type=int, help="number of rows to sample")
    parser.add_argument("-i", "--input", type=Path, default=SOURCE, help="input JSONL path")
    parser.add_argument("-o", "--output", type=Path, help="output JSONL path")
    parser.add_argument("--seed", type=int, default=42, help="random seed (default: 42)")
    args = parser.parse_args()

    destination = args.output or DATA / f"sample_random_n{args.size}_seed{args.seed}.jsonl"
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        count = sample_jsonl(args.input, destination, args.size, args.seed)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Sampled {args.size} of {count} rows into {destination} (seed: {args.seed})")


if __name__ == "__main__":
    main()
