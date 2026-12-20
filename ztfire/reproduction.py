"""Independent reconstruction of the thesis experiment design.

This module is a new implementation based on the written methodology in the
submitted thesis. It is NOT the original experiment source and cannot establish
that the thesis numbers are reproduced. All outputs are freshly measured.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import statistics
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

SEED = 2024
RULE_COUNTS = (25, 50, 100, 250, 500, 1000, 2000, 5000)
ROLES = ("faculty", "student", "admin", "guest")
RESOURCES = ("portal", "research_db", "finance_db", "iot_broker")
ROLE_ACCESS = {
    "faculty": {"portal", "research_db", "iot_broker"},
    "student": {"portal"},
    "admin": set(RESOURCES),
    "guest": set(),
}
RISK_NOISE_SD = 0.10      # reconstruction assumption, not a thesis parameter
COMPROMISED_SHARE = 0.03  # reconstruction assumption, not a thesis parameter
SIGNATURES = (b"../", b"UNION SELECT", b"<script", b"cmd.exe", b"/bin/sh")


@dataclass(frozen=True)
class Request:
    origin_internal: bool
    role: str
    source_zone: str
    destination_zone: str
    resource: str
    port: int
    device_compliant: bool
    mfa: bool
    risk: float
    business_hours: bool
    token_valid: bool
    payload: bytes
    malicious: bool
    # Hidden ground-truth attributes. Policies must not read these fields.
    true_risk: float = 0.0
    compromised: bool = False


def generate_requests(count: int = 24000, seed: int = SEED) -> list[Request]:
    if count < 1:
        raise ValueError("count must be positive")
    rng = random.Random(seed)
    rows = []
    for _ in range(count):
        internal = rng.random() < 0.82
        malicious = rng.random() < (0.12 if internal else 0.25)
        visible = malicious and rng.random() < 0.78
        payload = rng.choice(SIGNATURES) if visible else (
            b"normal application request" if not malicious else b"opaque encoded payload"
        )
        resource = rng.choices(RESOURCES, weights=(0.35, 0.25, 0.20, 0.20))[0]
        # Reconstruction assumption (not from the thesis): the policy sees a
        # noisy risk estimate, and a small share of sessions use stolen but
        # valid credentials. Both keep the ground truth independent of the
        # policy's own inputs, so zero-trust recall is not 1.0 by construction.
        true_risk = rng.random()
        observed_risk = round(min(1.0, max(0.0, true_risk + rng.gauss(0.0, RISK_NOISE_SD))), 6)
        compromised = rng.random() < COMPROMISED_SHARE
        role = rng.choices(ROLES, weights=(0.35, 0.30, 0.10, 0.25))[0]
        rows.append(Request(
            origin_internal=internal,
            role=role,
            source_zone=(
                rng.choices(
                    ("corp", "research", "finance", "iot", "guest"),
                    weights=(0.42, 0.18, 0.12, 0.10, 0.18),
                )[0] if internal else "external"
            ),
            destination_zone={"portal": "dmz", "research_db": "research",
                              "finance_db": "finance", "iot_broker": "iot"}[resource],
            resource=resource,
            port={"portal": 443, "research_db": 5432,
                  "finance_db": 5432, "iot_broker": 8883}[resource],
            device_compliant=rng.random() < 0.88,
            mfa=rng.random() < 0.90,
            risk=observed_risk,
            business_hours=rng.random() < 0.85,
            token_valid=rng.random() < 0.97,
            payload=payload,
            malicious=malicious,
            true_risk=round(true_risk, 6),
            compromised=compromised,
        ))
    return rows


def ground_truth(r: Request) -> bool:
    """Whether the request should be allowed. Uses hidden attributes
    (true_risk, compromised) that no policy mode can observe directly."""
    return (r.resource in ROLE_ACCESS[r.role] and r.device_compliant and r.mfa
            and r.true_risk < 0.63 and r.business_hours and r.token_valid
            and not r.malicious and not r.compromised)


def perimeter(r: Request) -> bool:
    """Coarse perimeter control: any internal origin to a permitted service port."""
    return r.origin_internal and r.port in {443, 5432, 8883}


def microsegment(r: Request) -> bool:
    """Explicit source-zone to destination-service allow-list."""
    allowed = {
        ("corp", "dmz", 443),
        ("research", "dmz", 443),
        ("research", "research", 5432),
        ("finance", "finance", 5432),
        ("iot", "iot", 8883),
        ("guest", "dmz", 443),
    }
    return (r.source_zone, r.destination_zone, r.port) in allowed


def zero_trust(r: Request) -> bool:
    identity = r.token_valid and r.role in ROLE_ACCESS and r.resource in ROLE_ACCESS[r.role]
    device = r.device_compliant
    context = r.business_hours and r.source_zone in {"corp", "research", "finance", "iot", "guest", "external"}
    risk_ok = r.risk < 0.63
    score = 0.30 * float(identity) + 0.25 * float(device) + 0.20 * float(context) + 0.25 * (1-r.risk)
    if not (identity and device and r.mfa and risk_ok):
        return False
    return score >= 0.72


def zero_trust_ips(r: Request) -> bool:
    return zero_trust(r) and not any(sig.lower() in r.payload.lower() for sig in SIGNATURES)


MODES: dict[str, Callable[[Request], bool]] = {
    "perimeter": perimeter,
    "microsegmentation": microsegment,
    "zero_trust": zero_trust,
    "zero_trust_ips": zero_trust_ips,
}


def confusion(rows: list[Request], decide: Callable[[Request], bool]) -> dict:
    tp = tn = fp = fn = 0
    for row in rows:
        actual, predicted = ground_truth(row), decide(row)
        if actual and predicted: tp += 1
        elif not actual and not predicted: tn += 1
        elif not actual and predicted: fp += 1
        else: fn += 1
    total = tp + tn + fp + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": precision, "recall": recall,
        "specificity": tn / (tn + fp) if tn + fp else 0.0,
        "f1": 2*precision*recall/(precision+recall) if precision+recall else 0.0,
        "unauthorized_exposure_rate": fp / (fp + tn) if fp + tn else 0.0,
    }


def time_mode(rows: list[Request], decide: Callable[[Request], bool], repeats: int = 20) -> dict:
    means, p95s = [], []
    for _ in range(repeats):
        samples = []
        for row in rows:
            start = time.perf_counter_ns()
            decide(row)
            samples.append((time.perf_counter_ns() - start) / 1000.0)
        means.append(statistics.fmean(samples))
        p95s.append(sorted(samples)[int(0.95 * (len(samples)-1))])
    return {
        "repetitions": repeats,
        "mean_us_per_request": statistics.fmean(means),
        "p95_us_per_request": statistics.fmean(p95s),
        "decisions_per_second_from_mean": 1_000_000 / statistics.fmean(means)
            if statistics.fmean(means) else None,
        "repeat_mean_us": means,
    }


def lookup_benchmark(seed: int = SEED) -> list[dict]:
    rng = random.Random(seed)
    results = []
    for count in RULE_COUNTS:
        rules = [(rng.randrange(1, 256), rng.randrange(1, 256), rng.choice((443,5432,8883)))
                 for _ in range(count)]
        target = rules[-1]
        indexed = set(rules)
        loops = max(100, 20000 // count)
        for label, lookup in (
            ("ordered_linear", lambda: target in rules),
            ("indexed_set", lambda: target in indexed),
        ):
            start = time.perf_counter_ns()
            for _ in range(loops): lookup()
            elapsed = time.perf_counter_ns() - start
            results.append({"rule_count": count, "algorithm": label,
                            "lookups": loops, "mean_us": elapsed / loops / 1000})
    return results


def data_path_benchmark(repeats: int = 8, mib: int = 16) -> list[dict]:
    chunk = b"A" * 1500
    payload = chunk * ((mib * 1024 * 1024) // len(chunk))
    results = []
    for label, inspect in (
        ("header_hash_baseline", False),
        ("signature_scan", True),
    ):
        durations = []
        for _ in range(repeats):
            start = time.perf_counter()
            for offset in range(0, len(payload), 1500):
                part = payload[offset:offset+1500]
                hashlib.sha256(part[:64]).digest()
                if inspect:
                    any(sig in part for sig in SIGNATURES)
            durations.append(time.perf_counter() - start)
        mean = statistics.fmean(durations)
        results.append({"mode": label, "mib": mib, "repetitions": repeats,
                        "mean_seconds": mean,
                        "throughput_mbit_s": len(payload)*8/mean/1_000_000 if mean else None})
    return results


def paired_t_statistic(a: list[float], b: list[float]) -> float | None:
    if len(a) != len(b) or len(a) < 2:
        return None
    diffs = [x-y for x,y in zip(a,b)]
    sd = statistics.stdev(diffs)
    if sd == 0:
        return 0.0 if statistics.fmean(diffs) == 0 else float("inf")
    return statistics.fmean(diffs) / (sd / (len(diffs) ** 0.5))


def run(output: Path, requests: int = 24000, seed: int = SEED,
        timing_requests: int = 12000, timing_repeats: int = 20) -> dict:
    rows = generate_requests(requests, seed)
    timingset = rows[:min(timing_requests, len(rows))]
    security = {name: confusion(rows, fn) for name, fn in MODES.items()}
    timing = {name: time_mode(timingset, fn, timing_repeats) for name, fn in MODES.items()}
    lookup = lookup_benchmark(seed)
    datapath = data_path_benchmark()
    baseline = timing["perimeter"]["repeat_mean_us"]
    stats = {name: paired_t_statistic(timing[name]["repeat_mean_us"], baseline)
             for name in MODES if name != "perimeter"}
    result = {
        "study": "ztfire_thesis_methodology_independent_reconstruction",
        "status": "reconstruction_not_original_source_reproduction",
        "seed": seed, "security_requests": len(rows),
        "assumptions": {"risk_noise_sd": RISK_NOISE_SD, "compromised_share": COMPROMISED_SHARE},
        "timing_requests": len(timingset), "timing_repetitions": timing_repeats,
        "security_effectiveness": security, "policy_timing": timing,
        "rule_lookup_scalability": lookup, "software_data_path": datapath,
        "paired_t_statistics_vs_perimeter": stats,
        "limitations": [
            "Synthetic dataset and policy implementation reconstructed from thesis prose.",
            "Ground truth uses hidden true risk and a 3% stolen-credential share; the noise level (SD 0.10) and share are reconstruction assumptions, not thesis parameters.",
            "No original source archive or raw thesis CSVs were recovered.",
            "Python timings are environment-dependent and are not firewall appliance throughput.",
            "Data-path scan is a Python microbenchmark, not Suricata or NIC throughput.",
            "Paired t-statistics are descriptive; inferential conclusions require distribution checks and degrees of freedom."
        ]
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    with (output.parent / "security_metrics.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["mode", *security["perimeter"].keys()])
        w.writeheader()
        for mode, metrics in security.items(): w.writerow({"mode": mode, **metrics})
    with (output.parent / "rule_lookup.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["rule_count","algorithm","lookups","mean_us"])
        w.writeheader(); w.writerows(lookup)
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--requests", type=int, default=24000)
    p.add_argument("--timing-requests", type=int, default=12000)
    p.add_argument("--repeats", type=int, default=20)
    p.add_argument("--seed", type=int, default=SEED)
    p.add_argument("--output", type=Path, default=Path("results/reconstruction.json"))
    a = p.parse_args()
    result = run(a.output, a.requests, a.seed, a.timing_requests, a.repeats)
    print(json.dumps({k:v for k,v in result.items() if k not in
                      {"policy_timing","rule_lookup_scalability","software_data_path"}}, indent=2))


if __name__ == "__main__":
    main()
