"""Simulated containment and verification tools operating strictly on SQLite sim_* tables."""

import uuid
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from app.agent.tools.registry import (
    EvidenceDraft,
    ToolCategory,
    ToolExecutionContext,
    ToolRegistry,
    ToolResult,
    ToolSpec,
)
from app.models import EvidenceClassification


class RevokeUserSessionsArgs(BaseModel):
    """Arguments for revoking active simulated sessions of a user."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str = Field(..., min_length=1, max_length=128, description="Username whose active sessions should be revoked.")
    reason: str = Field(..., min_length=3, max_length=500, description="Justification for revoking sessions.")


class BlockSourceIPArgs(BaseModel):
    """Arguments for creating a simulated firewall block rule."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    ip_address: IPvAnyAddress = Field(..., description="IPv4 or IPv6 address to block in simulated firewall.")
    reason: str = Field(..., min_length=3, max_length=500, description="Justification for blocking the IP.")


class SuspendUserAccountArgs(BaseModel):
    """Arguments for suspending a simulated IAM user account (always approval-gated)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str = Field(..., min_length=1, max_length=128, description="Username to suspend in simulated IAM.")
    reason: str = Field(..., min_length=3, max_length=500, description="Justification for account suspension.")


class VerifyContainmentStateArgs(BaseModel):
    """Arguments for verifying simulated containment changes in SQLite."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str | None = Field(default=None, description="Optional username to verify session/suspension state.")
    ip_address: IPvAnyAddress | None = Field(default=None, description="Optional IP address to verify firewall state.")


def _handle_revoke_user_sessions(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, RevokeUserSessionsArgs)
    cursor = ctx.conn.execute(
        """
        UPDATE sim_sessions
        SET status = 'revoked'
        WHERE username = ? AND status = 'active';
        """,
        (args.username,),
    )
    ctx.conn.commit()
    revoked_count = cursor.rowcount
    finding = {
        "action": "revoke_user_sessions",
        "username": args.username,
        "revoked_session_count": revoked_count,
        "reason": args.reason,
        "simulated": True,
    }
    return ToolResult(
        success=True,
        tool_name="revoke_user_sessions",
        data=finding,
        evidence_drafts=[
            EvidenceDraft(
                source_tool="revoke_user_sessions",
                structured_finding=finding,
                classification=EvidenceClassification.CONTAINMENT_STATE,
                deduplication_key=f"action:revoke_sessions:{args.username}",
            )
        ],
    )


def _handle_block_source_ip(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, BlockSourceIPArgs)
    ip_str = str(args.ip_address)
    now_iso = datetime.now(timezone.utc).isoformat()
    rule_id = f"fw-block-{uuid.uuid4().hex[:10]}"

    existing = ctx.conn.execute(
        "SELECT rule_id, action, active FROM sim_firewall_rules WHERE ip_address = ?;",
        (ip_str,),
    ).fetchone()

    if existing is not None:
        rule_id = str(existing["rule_id"])
        ctx.conn.execute(
            """
            UPDATE sim_firewall_rules
            SET action = 'block', reason = ?, active = 1, created_at = ?
            WHERE ip_address = ?;
            """,
            (args.reason, now_iso, ip_str),
        )
    else:
        ctx.conn.execute(
            """
            INSERT INTO sim_firewall_rules (rule_id, ip_address, action, reason, active, created_at)
            VALUES (?, ?, 'block', ?, 1, ?);
            """,
            (rule_id, ip_str, args.reason, now_iso),
        )
    ctx.conn.commit()

    finding = {
        "action": "block_source_ip",
        "rule_id": rule_id,
        "ip_address": ip_str,
        "rule_action": "block",
        "active": True,
        "reason": args.reason,
        "simulated": True,
    }
    return ToolResult(
        success=True,
        tool_name="block_source_ip",
        data=finding,
        evidence_drafts=[
            EvidenceDraft(
                source_tool="block_source_ip",
                structured_finding=finding,
                classification=EvidenceClassification.CONTAINMENT_STATE,
                deduplication_key=f"action:block_ip:{ip_str}",
            )
        ],
    )


def _handle_suspend_user_account(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, SuspendUserAccountArgs)
    ctx.conn.execute(
        """
        UPDATE sim_users
        SET is_suspended = 1
        WHERE username = ?;
        """,
        (args.username,),
    )
    sess_cursor = ctx.conn.execute(
        """
        UPDATE sim_sessions
        SET status = 'revoked'
        WHERE username = ? AND status = 'active';
        """,
        (args.username,),
    )
    ctx.conn.commit()
    finding = {
        "action": "suspend_user_account",
        "username": args.username,
        "is_suspended": True,
        "revoked_session_count": sess_cursor.rowcount,
        "reason": args.reason,
        "simulated": True,
    }
    return ToolResult(
        success=True,
        tool_name="suspend_user_account",
        data=finding,
        evidence_drafts=[
            EvidenceDraft(
                source_tool="suspend_user_account",
                structured_finding=finding,
                classification=EvidenceClassification.CONTAINMENT_STATE,
                deduplication_key=f"action:suspend_user:{args.username}",
            )
        ],
    )


def _handle_verify_containment_state(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, VerifyContainmentStateArgs)
    if args.username is None and args.ip_address is None:
        target_user: str | None = ctx.event.username
        target_ip: str | None = ctx.event.source_ip
    else:
        target_user = args.username
        target_ip = str(args.ip_address) if args.ip_address is not None else None

    user_row = None
    sessions = []
    if target_user is not None:
        user_row = ctx.conn.execute(
            "SELECT username, role, is_suspended, is_protected FROM sim_users WHERE username = ?;",
            (target_user,),
        ).fetchone()
        sessions = ctx.conn.execute(
            "SELECT session_id, status, source_ip FROM sim_sessions WHERE username = ?;",
            (target_user,),
        ).fetchall()

    fw_row = None
    if target_ip is not None:
        fw_row = ctx.conn.execute(
            "SELECT rule_id, ip_address, action, active, reason FROM sim_firewall_rules WHERE ip_address = ?;",
            (target_ip,),
        ).fetchone()

    active_sessions = [dict(s) for s in sessions if s["status"] == "active"]
    revoked_sessions = [dict(s) for s in sessions if s["status"] == "revoked"]

    finding: dict[str, object] = {
        "verified_username": target_user,
        "user_found": user_row is not None if target_user is not None else None,
        "user_suspended": bool(user_row["is_suspended"]) if user_row else None,
        "active_session_count": len(active_sessions) if target_user is not None else None,
        "revoked_session_count": len(revoked_sessions) if target_user is not None else None,
        "verified_ip": target_ip,
        "ip_blocked": (
            bool(fw_row and fw_row["action"] == "block" and fw_row["active"] == 1)
            if target_ip is not None
            else None
        ),
        "firewall_rule": dict(fw_row) if fw_row else None,
        "simulated": True,
    }
    return ToolResult(
        success=True,
        tool_name="verify_containment_state",
        data=finding,
        evidence_drafts=[
            EvidenceDraft(
                source_tool="verify_containment_state",
                structured_finding=finding,
                classification=EvidenceClassification.CONTAINMENT_STATE,
                deduplication_key=f"verify:{target_user or '-'}:{target_ip or '-'}",
            )
        ],
    )


def register_response_tools(registry: ToolRegistry) -> None:
    """Register simulated containment and verification tools."""
    registry.register(
        ToolSpec(
            name="revoke_user_sessions",
            description="Revoke active simulated sessions for a target user in SQLite (policy-checked).",
            args_model=RevokeUserSessionsArgs,
            category=ToolCategory.SIMULATED_ACTION,
            handler=_handle_revoke_user_sessions,
        )
    )
    registry.register(
        ToolSpec(
            name="block_source_ip",
            description="Add a simulated firewall block rule for a source IP in SQLite (policy-checked).",
            args_model=BlockSourceIPArgs,
            category=ToolCategory.SIMULATED_ACTION,
            handler=_handle_block_source_ip,
        )
    )
    registry.register(
        ToolSpec(
            name="suspend_user_account",
            description=(
                "Suspend a simulated IAM user account and revoke its active sessions. "
                "High-impact action: always requires human approval."
            ),
            args_model=SuspendUserAccountArgs,
            category=ToolCategory.SIMULATED_ACTION,
            handler=_handle_suspend_user_account,
        )
    )
    registry.register(
        ToolSpec(
            name="verify_containment_state",
            description="Read back simulated IAM, session, and firewall tables to verify containment actions.",
            args_model=VerifyContainmentStateArgs,
            category=ToolCategory.VERIFICATION,
            handler=_handle_verify_containment_state,
        )
    )
