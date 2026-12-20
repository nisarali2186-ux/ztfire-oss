import pytest

from ztfire.policy import AccessRequest, Decision, evaluate


def safe_request(**overrides):
    values = dict(
        subject="alice",
        role="viewer",
        resource="wiki",
        sensitivity="normal",
        device_managed=True,
        device_healthy=True,
        mfa_verified=False,
        network_zone="managed",
        risk_score=0.1,
    )
    values.update(overrides)
    return AccessRequest(**values)


def test_valid_low_risk_read_is_allowed():
    assert evaluate(safe_request()).decision is Decision.ALLOW


@pytest.mark.parametrize("role,action", [("viewer", "operate"), ("operator", "admin"), ("unknown", "read")])
def test_role_permissions_are_enforced(role, action):
    result = evaluate(safe_request(role=role), action=action)
    assert result.decision is Decision.DENY
    assert "role_not_authorized" in result.reasons or "unknown_role" in result.reasons


def test_unmanaged_device_is_denied():
    assert "device_not_managed" in evaluate(safe_request(device_managed=False)).reasons


def test_unhealthy_device_is_denied():
    assert "device_not_healthy" in evaluate(safe_request(device_healthy=False)).reasons


def test_high_sensitivity_requires_mfa():
    assert "mfa_required" in evaluate(safe_request(sensitivity="high")).reasons


def test_critical_requires_trusted_zone():
    result = evaluate(safe_request(sensitivity="critical", mfa_verified=True))
    assert "critical_resource_requires_trusted_zone" in result.reasons


def test_high_risk_is_denied():
    assert "risk_threshold_exceeded" in evaluate(safe_request(risk_score=0.95)).reasons


def test_invalid_context_is_denied():
    result = evaluate(safe_request(network_zone="public", risk_score=2.0))
    assert result.decision is Decision.DENY
    assert "invalid_network_zone" in result.reasons
    assert "invalid_risk_score" in result.reasons


def test_empty_identity_is_denied():
    assert "missing_subject" in evaluate(safe_request(subject=" ")).reasons
