"""Deterministic synthetic microbenchmark; not a network-performance test."""
import argparse
import json
import random
import time
from pathlib import Path

from .policy import AccessRequest, evaluate


def generate_request(rng: random.Random, index: int) -> AccessRequest:
    return AccessRequest(
        subject=f"synthetic-user-{index % 1000}",
        role=rng.choice(["viewer", "operator", "admin", "unknown"]),
        resource=f"synthetic-resource-{index % 100}",
        sensitivity=rng.choice(["low", "normal", "high", "critical"]),
        device_managed=rng.random() > 0.05,
        device_healthy=rng.random() > 0.08,
        mfa_verified=rng.random() > 0.25,
        network_zone=rng.choice(["trusted", "managed", "untrusted"]),
        risk_score=round(rng.random(), 4),
    )


def run(requests: int, seed: int) -> dict:
    if requests < 1:
        raise ValueError("requests must be >= 1")
    rng = random.Random(seed)
    samples = [generate_request(rng, i) for i in range(requests)]
    started = time.perf_counter()
    allowed = denied = 0
    for request in samples:
        if evaluate(request).decision.value == "allow":
            allowed += 1
        else:
            denied += 1
    elapsed = time.perf_counter() - started
    return {
        "benchmark": "synthetic_policy_evaluation_only",
        "seed": seed,
        "requests": requests,
        "allowed": allowed,
        "denied": denied,
        "elapsed_seconds": round(elapsed, 6),
        "decisions_per_second": round(requests / elapsed, 2) if elapsed else None,
        "warning": "Not firewall throughput, network latency, or thesis reproduction.",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--requests", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=Path("results/benchmark.json"))
    args = parser.parse_args()
    result = run(args.requests, args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
