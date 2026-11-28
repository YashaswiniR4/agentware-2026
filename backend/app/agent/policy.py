"""Code-enforced safety policy engine, emergency stop, and operator authentication."""

import hmac
import ipaddress
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException, status
from pydantic import BaseModel

from app.models import EmergencyStopResponse, PolicyDecision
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


def evaluate_simulated_action(
    conn: sqlite3.Connection,
    *,
    tool_name: str,
    validated_args: BaseModel,
    threat_score: int,
    allow_approved_execution: bool = False,
) -> PolicyEvaluationResult:
    """Enforce backend safety rules independently of LLM instructions."""
    target = _extract_target_entity(tool_name, validated_args)

    # 1. Emergency stop overrides everything (including approved executions)
    stop_state = get_emergency_stop_state(conn)
    if stop_state.enabled:
        return PolicyEvaluationResult(
            decision=PolicyDecision.DENIED,
            reason=f"Emergency stop is active ({stop_state.reason}); all simulated actions are blocked.",
            target_entity=target,
        )

    # 2. Hard blocks on protected infrastructure/accounts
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

        intel_row = conn.execute(
            "SELECT reputation FROM sim_threat_intel_ips WHERE ip_address = ?;",
            (target,),
        ).fetchone()
        fw_row = conn.execute(
            "SELECT action, active FROM sim_firewall_rules WHERE ip_address = ?;",
            (target,),
        ).fetchone()
        if (intel_row is not None and intel_row["reputation"] == "allowlisted") or (
            fw_row is not None and fw_row["action"] == "allow" and fw_row["active"] == 1
        ):
            return PolicyEvaluationResult(
                decision=PolicyDecision.DENIED,
                reason="Hard safety rule: cannot block an allowlisted infrastructure IP.",
                target_entity=target,
            )

        if allow_approved_execution or threat_score >= AUTONOMOUS_CONTAINMENT_THRESHOLD:
            return PolicyEvaluationResult(
                decision=PolicyDecision.PERMITTED,
                reason=(
                    "Approved by operator."
                    if allow_approved_execution
                    else f"Threat score ({threat_score}) meets autonomous IP block threshold ({AUTONOMOUS_CONTAINMENT_THRESHOLD})."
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

        if allow_approved_execution:
            return PolicyEvaluationResult(
                decision=PolicyDecision.PERMITTED,
                reason="High-impact action explicitly approved by operator.",
                target_entity=target,
            )

        if tool_name == "suspend_user_account":
            return PolicyEvaluationResult(
                decision=PolicyDecision.REQUIRES_APPROVAL,
                reason="Account suspension is a high-impact action requiring human operator approval.",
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
                    f"Low-impact session revocation for standard user permitted at threat score "
                    f"({threat_score} >= {AUTONOMOUS_CONTAINMENT_THRESHOLD})."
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

    return PolicyEvaluationResult(
        decision=PolicyDecision.DENIED,
        reason=f"Unknown or unpermitted simulated action tool '{tool_name}'.",
        target_entity=target,
    )
