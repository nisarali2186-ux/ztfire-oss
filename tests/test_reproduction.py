from ztfire.reproduction import (
    generate_requests, ground_truth, perimeter, microsegment,
    zero_trust, zero_trust_ips, confusion, paired_t_statistic,
)


def test_dataset_is_deterministic():
    assert generate_requests(100, 2024) == generate_requests(100, 2024)


def test_dataset_size_and_labels():
    rows = generate_requests(24000, 2024)
    assert len(rows) == 24000
    assert all(isinstance(ground_truth(r), bool) for r in rows)


def test_zero_trust_ips_never_allows_when_zero_trust_denies():
    for row in generate_requests(500, 2024):
        if not zero_trust(row):
            assert not zero_trust_ips(row)


def test_confusion_matrix_counts_all_samples():
    rows = generate_requests(250, 2024)
    metrics = confusion(rows, perimeter)
    assert metrics["tp"] + metrics["tn"] + metrics["fp"] + metrics["fn"] == 250


def test_microsegmentation_is_independent_of_identity():
    from dataclasses import replace

    base = generate_requests(1, 2024)[0]
    for source, expected in (("corp", True), ("external", False)):
        row = replace(base, source_zone=source, destination_zone="dmz",
                      resource="portal", port=443, origin_internal=source == "corp",
                      role="admin", token_valid=True, mfa=True)
        assert microsegment(row) is expected
        for change in ({"role": "guest"}, {"token_valid": False}, {"mfa": False}):
            assert microsegment(replace(row, **change)) is expected


def test_paired_t_statistic():
    assert paired_t_statistic([2, 3, 4], [1, 2, 3]) == float("inf")


def test_microsegmentation_is_a_strict_subset_of_perimeter_access():
    rows = generate_requests(24000, 2024)
    # The two policies can allow the same number of requests while allowing
    # different requests. Compare the actual decisions, not aggregate counts.
    assert all(not microsegment(row) or perimeter(row) for row in rows)
    assert any(perimeter(row) and not microsegment(row) for row in rows)


def test_ground_truth_is_not_identical_to_zero_trust():
    # Regression test: the evaluation must not be circular. If the policy's
    # decisions equal the labels on every request, recall/precision are
    # artefacts of the generator rather than measurements of the policy.
    rows = generate_requests(24000, 2024)
    assert any(zero_trust(r) != ground_truth(r) for r in rows)
    metrics = confusion(rows, zero_trust)
    assert metrics["fn"] > 0


def test_policies_do_not_read_hidden_fields():
    import inspect
    from ztfire import reproduction as m
    for fn in (m.perimeter, m.microsegment, m.zero_trust, m.zero_trust_ips):
        src = inspect.getsource(fn)
        assert "true_risk" not in src and "compromised" not in src
