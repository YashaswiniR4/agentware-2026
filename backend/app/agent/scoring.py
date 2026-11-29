"""Deterministic threat scoring, confidence, and uncertainty evaluation.

Scoring depends strictly on the triggering SecurityEvent and deduplicated EvidenceItem
records—never on LLM-supplied numbers.
"""

from app.models import (
    ActionRequestResponse,
    ActionStatus,
    EvidenceItemResponse,
    InvestigationVerdict,
    ScoreBreakdown,
    ScoreFactor,
    SecurityEventResponse,
    SeverityLevel,
)

_SEVERITY_BASE_POINTS: dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 10,
    SeverityLevel.MEDIUM: 30,
    SeverityLevel.HIGH: 50,
    SeverityLevel.CRITICAL: 70,
}

_EXPECTED_INTEL_TOOLS = {
    "lookup_ip_reputation",
    "get_user_profile_and_sessions",
    "inspect_auth_and_host_logs",
}


def compute_deterministic_score(
    event: SecurityEventResponse,
    evidence_items: list[EvidenceItemResponse],
) -> tuple[ScoreBreakdown, float, list[str]]:
    """Compute a reproducible 0..100 threat score, confidence, and uncertainty notes."""
    base_points = _SEVERITY_BASE_POINTS[event.severity]
    factors: list[ScoreFactor] = []

    ip_intel_items = [e for e in evidence_items if e.source_tool == "lookup_ip_reputation"]
    user_items = [e for e in evidence_items if e.source_tool == "get_user_profile_and_sessions"]
    telemetry_items = [e for e in evidence_items if e.source_tool == "inspect_auth_and_host_logs"]

    # 1. Threat intel signals (applied at most once per category)
    malicious_intel = [
        e for e in ip_intel_items
        if e.structured_finding.get("reputation") == "malicious"
    ]
    suspicious_intel = [
        e for e in ip_intel_items
        if e.structured_finding.get("reputation") == "suspicious"
    ]
    allowlisted_intel = [
        e for e in ip_intel_items
        if e.structured_finding.get("reputation") in {"allowlisted", "benign"}
    ]

    if malicious_intel:
        factors.append(
            ScoreFactor(
                rule_id="INTEL_MALICIOUS_IP",
                description="Source IP matched malicious classification in simulated threat-intel store.",
                points=20,
                evidence_refs=[e.evidence_id for e in malicious_intel],
            )
        )
    elif suspicious_intel:
        factors.append(
            ScoreFactor(
                rule_id="INTEL_SUSPICIOUS_IP",
                description="Source IP matched suspicious classification in simulated threat-intel store.",
                points=10,
                evidence_refs=[e.evidence_id for e in suspicious_intel],
            )
        )
    elif allowlisted_intel:
        factors.append(
            ScoreFactor(
                rule_id="INTEL_ALLOWLISTED_IP",
                description="Source IP belongs to an allowlisted/benign simulated network fixture.",
                points=-20,
                evidence_refs=[e.evidence_id for e in allowlisted_intel],
            )
        )

    # 2. Telemetry correlation signals
    burst_items = [
        e for e in telemetry_items
        if e.structured_finding.get("failed_login_burst") is True
    ]
    if burst_items:
        factors.append(
            ScoreFactor(
                rule_id="TELEMETRY_FAILED_LOGIN_BURST",
                description="Correlated authentication logs show a repeated failed-login burst.",
                points=15,
                evidence_refs=[e.evidence_id for e in burst_items],
            )
        )

    spray_items = [
        e for e in telemetry_items
        if e.structured_finding.get("password_spray_detected") is True
    ]
    if spray_items:
        factors.append(
            ScoreFactor(
                rule_id="TELEMETRY_PASSWORD_SPRAY",
                description="Correlated logs show failed logins across multiple user accounts from one source IP.",
                points=15,
                evidence_refs=[e.evidence_id for e in spray_items],
            )
        )

    success_after_failure_items = [
        e for e in telemetry_items
        if e.structured_finding.get("success_after_failure") is True
    ]
    if success_after_failure_items:
        factors.append(
            ScoreFactor(
                rule_id="TELEMETRY_SUCCESS_AFTER_FAILURE",
                description="A successful login occurred after authentication failures in the same window.",
                points=15,
                evidence_refs=[e.evidence_id for e in success_after_failure_items],
            )
        )

    priv_action_items = [
        e for e in telemetry_items
        if e.structured_finding.get("privilege_action_detected") is True
    ]
    if priv_action_items:
        factors.append(
            ScoreFactor(
                rule_id="TELEMETRY_PRIVILEGE_ACTION",
                description="Sensitive privilege-modification activity observed in correlated telemetry.",
                points=15,
                evidence_refs=[e.evidence_id for e in priv_action_items],
            )
        )

    # 3. IAM user risk signals
    admin_user_items = [
        e for e in user_items
        if e.structured_finding.get("role") == "admin"
    ]
    if admin_user_items:
        factors.append(
            ScoreFactor(
                rule_id="USER_PRIVILEGED_TARGET",
                description="Target account holds administrative privileges.",
                points=10,
                evidence_refs=[e.evidence_id for e in admin_user_items],
            )
        )

    mfa_disabled_items = [
        e for e in user_items
        if e.structured_finding.get("found") is True and e.structured_finding.get("mfa_enabled") is False
    ]
    if mfa_disabled_items:
        factors.append(
            ScoreFactor(
                rule_id="USER_MFA_DISABLED",
                description="Target account lacks MFA protection.",
                points=10,
                evidence_refs=[e.evidence_id for e in mfa_disabled_items],
            )
        )

    # 4. Clean MFA mitigating signal
    mfa_clean_items = [
        e for e in telemetry_items
        if e.structured_finding.get("mfa_clean_login") is True
    ]
    if mfa_clean_items and allowlisted_intel and not burst_items and not spray_items:
        factors.append(
            ScoreFactor(
                rule_id="USER_MFA_VERIFIED_CLEAN",
                description="Verified MFA login with zero failures from an allowlisted source.",
                points=-10,
                evidence_refs=[e.evidence_id for e in mfa_clean_items],
            )
        )

    raw_total = base_points + sum(f.points for f in factors)
    final_score = max(0, min(100, raw_total))
    breakdown = ScoreBreakdown(
        base_severity_points=base_points,
        factors=factors,
        raw_total=raw_total,
        final_score=final_score,
    )

    # Confidence & uncertainty based on substantive evidence coverage
    ip_weight = 0.0
    if ip_intel_items:
        ip_weight = 1.0 if any(
            e.structured_finding.get("reputation") not in {None, "unknown"}
            for e in ip_intel_items
        ) else 0.5

    user_weight = 0.0
    if user_items:
        user_weight = 1.0 if any(
            e.structured_finding.get("found") is True
            for e in user_items
        ) else 0.4

    telemetry_weight = 0.0
    if telemetry_items:
        telemetry_weight = 1.0 if any(
            int(e.structured_finding.get("matched_log_count") or 0) > 0  # type: ignore[arg-type]
            for e in telemetry_items
        ) else 0.5

    earned_weight = ip_weight + user_weight + telemetry_weight
    confidence = round(max(0.0, min(1.0, 0.15 + 0.85 * (earned_weight / 3.0))), 2)

    observed_tools = {e.source_tool for e in evidence_items}
    covered = observed_tools & _EXPECTED_INTEL_TOOLS
    uncertainty_notes: list[str] = []
    missing_tools = sorted(_EXPECTED_INTEL_TOOLS - covered)
    if missing_tools:
        uncertainty_notes.append(
            f"Incomplete evidence coverage; unqueried tools: {', '.join(missing_tools)}."
        )
    if ip_intel_items and ip_weight < 1.0:
        uncertainty_notes.append(
            "Source IP has no local threat-intel record (reputation unknown)."
        )
    if any(e.structured_finding.get("is_test_net") is True for e in ip_intel_items):
        uncertainty_notes.append(
            "Source IP is in an RFC 5737 TEST-NET range; threat intelligence comes strictly from simulated fixtures."
        )
    if any(e.structured_finding.get("found") is False for e in user_items):
        uncertainty_notes.append("Target username was not found in the simulated IAM directory.")
    if telemetry_items and telemetry_weight < 1.0:
        uncertainty_notes.append("No telemetry logs matched the queried time window.")
    if 25 <= final_score < 55:
        uncertainty_notes.append("Threat score is in the moderate/ambiguous range; ongoing monitoring recommended.")

    return breakdown, confidence, uncertainty_notes


def determine_verdict(
    threat_score: int,
    actions: list[ActionRequestResponse],
) -> InvestigationVerdict:
    """Derive deterministic investigation verdict from score and verified action state."""
    if any(a.status == ActionStatus.PENDING_APPROVAL for a in actions):
        return InvestigationVerdict.ESCALATED_FOR_APPROVAL

    # Never report confirmed containment unless verification evidence confirmed at least one action.
    if any(a.status == ActionStatus.VERIFIED for a in actions):
        return InvestigationVerdict.CONFIRMED_THREAT_CONTAINED

    if threat_score >= 55:
        return InvestigationVerdict.SUSPICIOUS_MONITOR
    if threat_score >= 25:
        return InvestigationVerdict.SUSPICIOUS_MONITOR
    return InvestigationVerdict.FALSE_POSITIVE
