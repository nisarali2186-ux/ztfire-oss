"""Paired synthetic policy comparison. Run with python -m ztfire.evaluate."""
import csv
from pathlib import Path
from time import perf_counter_ns

from .reproduction import MODES, confusion, generate_requests


def evaluate(seed, count=24000, repeats=5):
    rows = generate_requests(count, seed)
    modes = list(MODES.items())
    counts = []
    timings = []
    for name, decide in modes:
        stats = confusion(rows, decide)
        counts.append([seed, name, *(stats[k] for k in ("tp", "tn", "fp", "fn"))])
    # The confusion pass warms up each policy. Rotate the order for each pass.
    for trial in range(repeats):
        i = (seed + trial) % len(modes)
        for name, decide in modes[i:] + modes[:i]:
            start = perf_counter_ns()
            for row in rows:
                decide(row)
            elapsed = perf_counter_ns() - start
            timings.append([seed, trial + 1, name, count, elapsed])
    return counts, timings


def main():
    dest = Path("results")
    dest.mkdir(exist_ok=True)
    with (dest / "counts.csv").open("w", newline="") as a, (
        dest / "timings.csv"
    ).open("w", newline="") as b:
        counts = csv.writer(a, lineterminator="\n")
        timings = csv.writer(b, lineterminator="\n")
        counts.writerow(["seed", "mode", "tp", "tn", "fp", "fn"])
        timings.writerow(["seed", "trial", "mode", "requests", "elapsed_ns"])
        for seed in range(2024, 2044):
            c, t = evaluate(seed)
            counts.writerows(c)
            timings.writerows(t)


if __name__ == "__main__":
    main()
