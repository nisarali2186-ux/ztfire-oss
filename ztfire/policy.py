"""Explainable, default-deny contextual access policy engine.

This module evaluates synthetic policy context only. It does not enforce
network access or communicate with identity/firewall systems.
"""
from dataclasses import dataclass
from enum import Enum


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class AccessRequest:
    subject: str
    role: str
    resource: str
    sensitivity: str = "normal"
    device_managed: bool = False
    device_healthy: bool = False
    mfa_verified: bool = False
    network_zone: str = "untrusted"
    risk_score: float = 1.0


@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    reasons: tuple[str, ...]


VALID_SENSITIVITY = {"low", "normal", "high", "critical"}
VALID_ZONES = {"trusted", "managed", "untrusted"}
ROLE_PERMISSIONS = {
    "viewer": {"read"},
    "operator": {"read", "operate"},
    "admin": {"read", "operate", "admin"},
}


def evaluate(request: AccessRequest, action: str = "read") -> PolicyResult:
    """Evaluate one request. Any missing/invalid/unsafe context denies access."""
    reasons: list[str] = []

    if not request.subject.strip():
        reasons.append("missing_subject")
    if not request.resource.strip():
        reasons.append("missing_resource")
    if request.role not in ROLE_PERMISSIONS:
        reasons.append("unknown_role")
    elif action not in ROLE_PERMISSIONS[request.role]:
        reasons.append("role_not_authorized")

    if request.sensitivity not in VALID_SENSITIVITY:
        reasons.append("invalid_resource_sensitivity")
    if request.network_zone not in VALID_ZONES:
        reasons.append("invalid_network_zone")
    if not 0.0 <= request.risk_score <= 1.0:
        reasons.append("invalid_risk_score")
    elif request.risk_score >= 0.8:
        reasons.append("risk_threshold_exceeded")

    if not request.device_managed:
        reasons.append("device_not_managed")
    if not request.device_healthy:
        reasons.append("device_not_healthy")

    if request.sensitivity in {"high", "critical"} and not request.mfa_verified:
        reasons.append("mfa_required")
    if request.sensitivity == "critical" and request.network_zone != "trusted":
        reasons.append("critical_resource_requires_trusted_zone")
    if request.network_zone == "untrusted" and action != "read":
        reasons.append("untrusted_zone_restricted")

    if reasons:
        return PolicyResult(Decision.DENY, tuple(reasons))
    return PolicyResult(Decision.ALLOW, ("all_policy_checks_passed",))
