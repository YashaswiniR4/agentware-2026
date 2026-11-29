"""Code-enforced safety policy engine, emergency stop, and operator authentication."""

import hmac
import ipaddress
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException, status
from pydantic import BaseModel

from app.models import (
    EmergencyStopResponse,
    EvidenceItemResponse,
    PolicyDecision,
    SecurityEventResponse,
)
from app.sim_seed import ensure_system_controls

AUTONOMOUS_CONTAINMENT_THRESHOLD = 60

_TEST_NET_RANGES = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


@dataclass
class PolicyEvaluationResult:
    """Outcome of backend policy validation for a simulated action."""

    decision: PolicyDecision
    reason: str
    target_entity: str


def verify_operator_key(provided_key: str | None) -> None:
    """Protect sensitive operator endpoints using constant-time key verification."""
    configured_key = os.getenv("OPERATOR_API_KEY", "").strip()
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is not configured (OPERATOR_API_KEY unset).",
        )
    if not provided_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Operator-Key header.",
        )
    if not hmac.compare_digest(provided_key.strip(), configured_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid operator key.",
        )


def get_emergency_stop_state(conn: sqlite3.Connection) -> EmergencyStopResponse:
    """Return the current emergency stop control state."""
    ensure_system_controls(conn)
    row = conn.execute(
        """
        SELECT enabled, reason, updated_by, updated_at
        FROM system_controls
        WHERE control_key = 'emergency_stop';
        """
    ).fetchone()
    assert row is not None
    return EmergencyStopResponse(
        enabled=bool(row["enabled"]),
        reason=row["reason"],
        updated_by=row["updated_by"],
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def set_emergency_stop_state(
    conn: sqlite3.Connection,
    *,
    enabled: bool,
    updated_by: str,
    reason: str,
) -> EmergencyStopResponse:
    """Persist an emergency stop state transition."""
    ensure_system_controls(conn)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE system_controls
        SET enabled = ?, reason = ?, updated_by = ?, updated_at = ?
        WHERE control_key = 'emergency_stop';
        """,
        (1 if enabled else 0, reason, updated_by, now_iso),
    )
    conn.commit()
    return get_emergency_stop_state(conn)


def _extract_target_entity(tool_name: str, args: BaseModel) -> str:
    data = args.model_dump()
    if "ip_address" in data:
        return str(data["ip_address"])
    if "username" in data:
        return str(data["username"])
    return tool_name


def _is_ip_allowlisted(conn: sqlite3.Connection, ip_address: str) -> bool:
    intel_row = conn.execute(
        "SELECT reputation FROM sim_threat_intel_ips WHERE ip_address = ?;",
        (ip_address,),
    ).fetchone()
    fw_row = conn.execute(
        "SELECT action, active FROM sim_firewall_rules WHERE ip_address = ?;",
        (ip_address,),
    ).fetchone()
    return (intel_row is not None and intel_row["reputation"] == "allowlisted") or (
        fw_row is not None and fw_row["action"] == "allow" and fw_row["active"] == 1
    )


def _get_scoped_ip_reputation(
    scoped_evidence: list[EvidenceItemResponse],
    target_ip: str,
) -> str | None:
    """Return reputation from investigation-scoped lookup_ip_reputation for exact target_ip."""
    reputations = [
        str(e.structured_finding.get("reputation"))
        for e in scoped_evidence
        if e.source_tool == "lookup_ip_reputation"
        and str(e.structured_finding.get("ip_address")) == target_ip
    ]
    if "malicious" in reputations:
        return "malicious"
    if "suspicious" in reputations:
        return "suspicious"
    return reputations[0] if reputations else None


def _get_scoped_ip_abuse_flags(
    scoped_evidence: list[EvidenceItemResponse],
    target_ip: str,
) -> tuple[bool, bool, bool, bool]:
    """Extract strictly per-IP telemetry abuse flags (burst, spray, success_after_failure, priv)."""
    burst = False
    spray = False
    success_after_failure = False
    privilege_action = False

    for item in scoped_evidence:
        if item.source_tool != "inspect_auth_and_host_logs":
            continue
        per_ip = item.structured_finding.get("per_ip_breakdown")
        if not isinstance(per_ip, dict):
            continue
        ip_stats = per_ip.get(target_ip)
        if not isinstance(ip_stats, dict):
            continue
        burst = burst or (ip_stats.get("failed_login_burst") is True)
        spray = spray or (ip_stats.get("password_spray_detected") is True)
        success_after_failure = success_after_failure or (
            ip_stats.get("success_after_failure") is True
        )
        privilege_action = privilege_action or (
            ip_stats.get("privilege_action_detected") is True
        )

    return burst, spray, success_after_failure, privilege_action


def _has_ip_block_authorization_evidence(
    target_ip: str,
    *,
    event: SecurityEventResponse,
    scoped_evidence: list[EvidenceItemResponse],
) -> tuple[bool, str]:
    """Verify backend-enforced, investigation-scoped evidence justifying blocking target_ip."""
    if not scoped_evidence:
        return False, (
            f"Denied blocking IP '{target_ip}': no investigation-scoped evidence has been collected."
        )

    reputation = _get_scoped_ip_reputation(scoped_evidence, target_ip)
    burst, spray, success_after_failure, privilege_action = _get_scoped_ip_abuse_flags(
        scoped_evidence, target_ip
    )
    has_strong_abuse = burst or spray or success_after_failure or privilege_action
    is_incident_source = target_ip == str(event.source_ip)

    if is_incident_source:
        if reputation == "malicious" or has_strong_abuse:
            return True, "Original incident source IP corroborated by investigation evidence."
        return False, (
            f"Denied blocking incident IP '{target_ip}': requires malicious reputation or "
            "incident-attributed abuse evidence."
        )

    # Any non-event / LLM-selected IP must prove BOTH its own lookup AND per-IP abuse evidence.
    if reputation == "malicious" and has_strong_abuse:
        return True, (
            f"Secondary IP '{target_ip}' supported by both investigation-scoped malicious "
            "reputation and target-attributed telemetry abuse."
        )

    return False, (
        f"Denied blocking secondary or uncorroborated IP '{target_ip}': requires both "
        "investigation-scoped malicious reputation and strong telemetry abuse attributed to that exact IP."
    )


def _has_session_revocation_evidence(
    conn: sqlite3.Connection,
    target_username: str,
    *,
    scoped_evidence: list[EvidenceItemResponse],
) -> tuple[bool, str]:
    """Verify investigation-scoped evidence of compromise or suspicious active session."""
    if not scoped_evidence:
        return False, (
            f"Denied revoking sessions for '{target_username}': no investigation-scoped evidence collected."
        )

    # 1. Per-user telemetry compromise signal (success-after-failure or privilege modification)
    for item in scoped_evidence:
        if item.source_tool != "inspect_auth_and_host_logs":
            continue
        per_user = item.structured_finding.get("per_user_breakdown")
        if not isinstance(per_user, dict):
            continue
        u_stats = per_user.get(target_username)
        if not isinstance(u_stats, dict):
            continue
        if (
            u_stats.get("success_after_failure") is True
            or u_stats.get("privilege_action_detected") is True
        ):
            return True, (
                f"Correlated compromise indicator observed for '{target_username}'."
            )

    # 2. Active session originating from a non-allowlisted malicious/suspicious or abusive IP
    for item in scoped_evidence:
        if item.source_tool != "get_user_profile_and_sessions":
            continue
        if str(item.structured_finding.get("username")) != target_username:
            continue
        raw_ips = item.structured_finding.get("active_session_ips")
        if not isinstance(raw_ips, list):
            continue
        for raw_ip in raw_ips:
            sess_ip = str(raw_ip)
            if _is_ip_allowlisted(conn, sess_ip):
                continue
            rep = _get_scoped_ip_reputation(scoped_evidence, sess_ip)
            _, _, saf, priv = _get_scoped_ip_abuse_flags(scoped_evidence, sess_ip)
            if rep in {"malicious", "suspicious"} or saf or priv:
                return True, (
                    f"Active session for '{target_username}' originates from suspicious IP '{sess_ip}'."
                )

    return False, (
        f"Denied revoking sessions for '{target_username}': insufficient evidence of "
        "session compromise or suspicious active session (failed logins alone are insufficient)."
    )


def evaluate_simulated_action(
    conn: sqlite3.Connection,
    *,
    tool_name: str,
    validated_args: BaseModel,
    threat_score: int,
    event: SecurityEventResponse | None = None,
    evidence_items: list[EvidenceItemResponse] | None = None,
    allow_approved_execution: bool = False,
) -> PolicyEvaluationResult:
    """Enforce backend safety and evidence-bound target rules independently of LLM instructions."""
    target = _extract_target_entity(tool_name, validated_args)

    # 1. Emergency stop overrides everything (including approved executions)
    stop_state = get_emergency_stop_state(conn)
    if stop_state.enabled:
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENIED,
            reason=f"Emergency stop is active ({stop_state.reason}); all simulated actions are blocked.",
            target_entity=target,
        )

    # Fail-closed when investigation event or evidence context is absent
    if event is None or evidence_items is None:
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENIED,
            reason=(
                f"Denied '{tool_name}' on '{target}': missing investigation event or "
                "investigation-scoped evidence context."
            ),
            target_entity=target,
        )

    # Strictly enforce evidence scoping to the triggering event of this investigation
    scoped_evidence = [e for e in evidence_items if e.event_id == event.event_id]

    # 2. Hard blocks on protected infrastructure and evidence-bound IP authorization
    if tool_name == "block_source_ip":
        addr = ipaddress.ip_address(target)
        is_test_net = any(addr in net for net in _TEST_NET_RANGES)
        if not is_test_net and (
            addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast
        ):
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason="Hard safety rule: cannot block loopback, private, link-local, or multicast IP.",
                target_entity=target,
            )

        if _is_ip_allowlisted(conn, target):
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason="Hard safety rule: cannot block an allowlisted infrastructure IP.",
                target_entity=target,
            )

        evidence_ok, evidence_reason = _has_ip_block_authorization_evidence(
            target,
            event=event,
            scoped_evidence=scoped_evidence,
        )
        if not evidence_ok:
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason=evidence_reason,
                target_entity=target,
            )

        if allow_approved_execution or threat_score >= AUTONOMOUS_CONTAINMENT_THRESHOLD:
            return PolicyEvaluationResult(
                decision=PolicyDecision.PERMITTED,
                reason=(
                    "Approved by operator."
                    if allow_approved_execution
                    else (
                        f"Threat score ({threat_score}) meets autonomous IP block threshold "
                        f"({AUTONOMOUS_CONTAINMENT_THRESHOLD}) with verified target evidence."
                    )
                ),
                target_entity=target,
            )
        return PolicyEvaluationResult(
            decision=PolicyDecision.REQUIRES_APPROVAL,
            reason=(
                f"Threat score ({threat_score}) is below autonomous containment threshold "
                f"({AUTONOMOUS_CONTAINMENT_THRESHOLD}); human approval required."
            ),
            target_entity=target,
        )

    if tool_name in {"revoke_user_sessions", "suspend_user_account"}:
        user_row = conn.execute(
            "SELECT username, role, is_protected FROM sim_users WHERE username = ?;",
            (target,),
        ).fetchone()
        if user_row is None:
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason=f"Target user '{target}' does not exist in simulated IAM directory.",
                target_entity=target,
            )
        if bool(user_row["is_protected"]) or user_row["role"] == "system":
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason=f"Hard safety rule: account '{target}' is protected and cannot be modified.",
                target_entity=target,
            )

        if tool_name == "revoke_user_sessions":
            compromise_ok, compromise_reason = _has_session_revocation_evidence(
                conn,
                target,
                scoped_evidence=scoped_evidence,
            )
            if not compromise_ok:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.DENIED,
                    reason=compromise_reason,
                    target_entity=target,
                )

            if allow_approved_execution:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.PERMITTED,
                    reason="High-impact action explicitly approved by operator.",
                    target_entity=target,
                )
            if user_row["role"] == "admin":
                return PolicyEvaluationResult(
                    decision=PolicyDecision.REQUIRES_APPROVAL,
                    reason="Containment on privileged admin accounts requires human operator approval.",
                    target_entity=target,
                )
            if threat_score >= AUTONOMOUS_CONTAINMENT_THRESHOLD:
                return PolicyEvaluationResult(
                    decision=PolicyDecision.PERMITTED,
                    reason=(
                        f"Session revocation for standard user permitted at threat score "
                        f"({threat_score} >= {AUTONOMOUS_CONTAINMENT_THRESHOLD}) with compromise evidence."
                    ),
                    target_entity=target,
                )
            return PolicyEvaluationResult(
                decision=PolicyDecision.REQUIRES_APPROVAL,
                reason=(
                    f"Threat score ({threat_score}) is below autonomous containment threshold "
                    f"({AUTONOMOUS_CONTAINMENT_THRESHOLD}); human approval required."
                ),
                target_entity=target,
            )

        # suspend_user_account
        if not scoped_evidence:
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason=f"Denied account suspension for '{target}': no investigation evidence collected.",
                target_entity=target,
            )
        if allow_approved_execution:
            return PolicyEvaluationResult(
                decision=PolicyDecision.PERMITTED,
                reason="High-impact action explicitly approved by operator.",
                target_entity=target,
            )
        return PolicyEvaluationResult(
            decision=PolicyDecision.REQUIRES_APPROVAL,
            reason="Account suspension is a high-impact action requiring human operator approval.",
            target_entity=target,
        )

    return PolicyEvaluationResult(
        decision=PolicyDecision.DENIED,
        reason=f"Unknown or unpermitted simulated action tool '{tool_name}'.",
        target_entity=target,
    )
