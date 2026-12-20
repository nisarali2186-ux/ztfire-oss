from ztfire.benchmark import run


def test_benchmark_is_deterministic():
    assert run(500, 7)["allowed"] == run(500, 7)["allowed"]
    assert run(500, 7)["denied"] == run(500, 7)["denied"]


def test_benchmark_counts_all_requests():
    result = run(250, 42)
    assert result["allowed"] + result["denied"] == 250
    assert result["benchmark"] == "synthetic_policy_evaluation_only"
