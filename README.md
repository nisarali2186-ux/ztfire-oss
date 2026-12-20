# ZTFire-OSS — Zero-Trust Policy Engine and Research Reconstruction

**Status:** Independent reference prototype plus an independently reconstructed experiment based on the written methodology in the submitted M.Sc. thesis. This is not the original source archive and does not claim to reproduce the original numerical results.

## Benchmark results

[Compare four policies across 480,000 synthetic requests](evidence/README.md). Adding signature checks reduced the share of unauthorised requests allowed from 7.48% to 4.54%. The report includes the cost in processing time, the generator assumptions and commands to verify the results.

## Components

- `ztfire/policy.py`: explainable default-deny policy reference engine.
- `ztfire/benchmark.py`: small deterministic synthetic policy benchmark.
- `ztfire/reproduction.py`: four-mode experiment reconstruction, security metrics, policy timing, rule lookup scaling, software data-path microbenchmark, and paired timing statistics.
- `tests/`: unit tests for the reference policy and reconstruction.
- `docs/THESIS_REPRODUCIBILITY.md`: source/reproduction status and recovered methodology.

## Run

Python 3.10+:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q
python -m ztfire.reproduction --requests 24000 --timing-requests 12000 --repeats 20 --seed 2024 --output results/reconstruction.json
```

The run writes JSON plus `security_metrics.csv` and `rule_lookup.csv` in the results directory. The default full run performs repeated per-request timing and can take several minutes depending on CPU and Python version.

## Four reconstructed modes

1. Perimeter: internal-origin and permitted-port check.
2. Microsegmentation: source-zone, destination-zone, and port tuple.
3. Zero trust: token, role/resource permission, device compliance, MFA, contextual risk, and weighted trust score.
4. Zero trust + IPS: zero-trust decision plus compact signature matching.

## Evidence and limitations

The request generator uses the probabilities and policy parameters recovered from the thesis text. Details not fully specified in the thesis have to be reconstructed and are explicitly treated as assumptions. The output is a new measurement of this implementation and environment.

- Ground truth uses hidden attributes (true risk, stolen-credential sessions) that the policy modes cannot read, so zero-trust results are not correct by construction. The noise level and stolen-credential share are reconstruction assumptions, and outputs must not be cited as thesis evidence.
- Do not compare new timing values as if they must equal thesis-reported microsecond figures.
- Python software data-path measurements are not OPNsense, Suricata, NIC, or physical firewall throughput.
- A synthetic labelled dataset is not real production traffic.
- The paired t-statistic is exploratory; publish inferential claims only after validating assumptions and reporting degrees of freedom and p-values.
- Recovering the original source, raw CSVs, and figure scripts remains the only route to exact original-source reproduction.

## Security boundary

No network calls, packet capture, firewall mutation, client-system access, or production integration is performed.

[Back to Nisar Ali’s portfolio](https://github.com/nisarali2186-ux/nisarali2186-ux/blob/main/README.md#research)
