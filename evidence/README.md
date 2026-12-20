# What changes when we add signature checks?

Across 480,000 synthetic requests, the signature check blocked 11,779 additional unauthorised requests. Both zero-trust modes denied the same 5,065 valid requests. The extra check raised median processing time from 227 to 576 ns per decision on this host.

| Policy | Unauthorised requests allowed | Range across seeds | Valid requests denied | Median ns per decision |
|---|---:|---:|---:|---:|
| Perimeter | 81.50% | 80.92–82.00% | 15.85% | 51 |
| Microsegmentation | 27.42% | 27.06–27.81% | 59.09% | 146 |
| Zero trust | 7.48% | 6.99–7.70% | 6.37% | 227 |
| Zero trust + signature checks | 4.54% | 4.33–4.82% | 6.37% | 576 |

## How to interpret the result

The [generator and policies](../ztfire/reproduction.py) share assumptions. The generator draws visible malicious payloads from the same signature list that the filter checks. Valid payloads never contain those signatures. This explains the unchanged valid denial rate and makes the result optimistic for a real network. The labels also share role and device rules with zero trust, which favours that policy.

These are synthetic comparisons of an independent reconstruction. They cannot establish the effectiveness of a deployed firewall or reproduce the original thesis measurements.

## Method

- Each mode saw the same 24,000 requests for each seed from 2024 through 2043. The 20 seed batches contained 400,524 unauthorised and 79,476 valid requests in total.
- Allow is the positive decision. The pooled rates are FP / (FP + TN) and FN / (TP + FN). Ranges show the smallest and largest per-seed rates.
- CPython 3.12.16, Linux x86-64. After one classification pass, the [runner](../ztfire/evaluate.py) rotated policy order over five timed passes per seed. The table reports the median of 100 batch means per mode. Timings include Python loop overhead and exclude generation, network I/O and packet processing.
- A second complete run produced byte-identical decision counts. Timing varies by host and load. The first run is archived here.

## Reproduce from the repository root

```sh
python3 evidence/report.py
python3 -m ztfire.evaluate
python3 evidence/report.py results
diff -u evidence/counts.csv results/counts.csv
```

Use Python 3.12 for direct comparison. The runner writes to `results/` and leaves the archive intact. An empty diff means every count matched.

[Decision counts](counts.csv) · [Batch timings](timings.csv) · [Analysis script](report.py)
