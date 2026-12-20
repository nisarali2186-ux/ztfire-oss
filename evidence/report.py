"""Summarise archived or freshly generated CSV files using only Python."""
import csv
from pathlib import Path
from statistics import median
import sys

base = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent
with (base / 'counts.csv').open() as f:
    counts = list(csv.DictReader(f))
with (base / 'timings.csv').open() as f:
    timings = list(csv.DictReader(f))
for mode in dict.fromkeys(r['mode'] for r in counts):
    rows = [r for r in counts if r['mode'] == mode]
    tp, tn, fp, fn = [sum(int(r[k]) for r in rows) for k in ('tp','tn','fp','fn')]
    rates = [100 * int(r['fp']) / (int(r['fp']) + int(r['tn'])) for r in rows]
    times = [int(r['elapsed_ns']) / int(r['requests']) for r in timings if r['mode'] == mode]
    print(mode, 'TP TN FP FN', tp, tn, fp, fn,
          f'exposure {100*fp/(fp+tn):.2f}% (range {min(rates):.2f}–{max(rates):.2f})',
          f'valid denied {100*fn/(tp+fn):.2f}% median {median(times):.0f} ns')
