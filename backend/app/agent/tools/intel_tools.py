"""Read-only investigation and correlation tools backed by SQLite."""

import ipaddress

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from app.agent.correlation import correlate_telemetry
from app.agent.tools.registry import (
    EvidenceDraft,
    ToolCategory,
    ToolExecutionContext,
    ToolRegistry,
    ToolResult,
    ToolSpec,
)
from app.models import EvidenceClassification

_TEST_NET_RANGES = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _classify_ip_scope(ip_str: str) -> tuple[str, bool]:
    addr = ipaddress.ip_address(ip_str)
    if any(addr in net for net in _TEST_NET_RANGES):
        return "rfc5737_test_net_simulated", True
    if addr.is_loopback:
        return "loopback", False
    if addr.is_private:
        return "private_rfc1918", False
    if addr.is_link_local or addr.is_reserved or addr.is_multicast:
        return "reserved_special", False
    return "public_unverified", False


class QueryEventHistoryArgs(BaseModel):
    """Arguments for querying historical security events."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source_ip: str | None = Field(default=None, description="Optional IP address filter.")
    username: str | None = Field(default=None, description="Optional username filter.")
    limit: int = Field(default=20, ge=1, le=100, description="Maximum number of events to return.")


class LookupIPReputationArgs(BaseModel):
    """Arguments for checking simulated IP threat intelligence."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    ip_address: IPvAnyAddress = Field(..., description="IPv4 or IPv6 address to inspect.")


class GetUserProfileArgs(BaseModel):
    """Arguments for retrieving simulated IAM user profile and active sessions."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str = Field(..., min_length=1, max_length=128, description="Target username.")


class InspectTelemetryArgs(BaseModel):
    """Arguments for inspecting correlated auth and host telemetry logs."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str | None = Field(default=None, description="Optional username to filter logs.")
    source_ip: str | None = Field(default=None, description="Optional source IP to filter logs.")
    window_minutes: int = Field(default=60, ge=5, le=1440, description="Correlation time window in minutes.")


def _handle_query_event_history(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, QueryEventHistoryArgs)
    clauses: list[str] = []
    params: list[object] = []
    if args.source_ip:
        clauses.append("source_ip = ?")
        params.append(args.source_ip)
    if args.username:
        clauses.append("username = ?")
        params.append(args.username)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(args.limit)
    rows = ctx.conn.execute(
        f"""
        SELECT event_id, event_type, source_ip, username, timestamp, severity, description
        FROM security_events
        {where_sql}
        ORDER BY timestamp DESC
        LIMIT ?;
        """,
        params,
    ).fetchall()
    events = [dict(row) for row in rows]
    distinct_users = sorted({str(e["username"]) for e in events})
    distinct_ips = sorted({str(e["source_ip"]) for e in events})

    finding = {
        "queried_source_ip": args.source_ip,
        "queried_username": args.username,
        "matching_event_count": len(events),
        "distinct_users": distinct_users,
        "distinct_ips": distinct_ips,
    }
    dedup_key = f"query_event_history:{args.source_ip or '*'}:{args.username or '*'}"
    classification = (
        EvidenceClassification.CORROBORATING_TELEMETRY
        if len(events) > 1
        else EvidenceClassification.BENIGN_CONTEXT
    )
    return ToolResult(
        success=True,
        tool_name="query_event_history",
        data={**finding, "events": events},
        evidence_drafts=[
            EvidenceDraft(
                source_tool="query_event_history",
                structured_finding=finding,
                classification=classification,
                deduplication_key=dedup_key,
            )
        ],
    )


def _handle_lookup_ip_reputation(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, LookupIPReputationArgs)
    ip_str = str(args.ip_address)
    ip_scope, is_test_net = _classify_ip_scope(ip_str)

    row = ctx.conn.execute(
        """
        SELECT ip_address, reputation, threat_category, confidence, is_test_net, data_source, notes
        FROM sim_threat_intel_ips
        WHERE ip_address = ?;
        """,
        (ip_str,),
    ).fetchone()

    if row is not None:
        finding = {
            "ip_address": ip_str,
            "ip_scope": ip_scope,
            "is_test_net": bool(row["is_test_net"]) or is_test_net,
            "reputation": row["reputation"],
            "threat_category": row["threat_category"],
            "intel_confidence": float(row["confidence"]),
            "data_source": row["data_source"],
            "notes": row["notes"],
            "simulated_disclaimer": (
                "RFC 5737 TEST-NET simulated fixture only; not real public IP reputation."
                if (bool(row["is_test_net"]) or is_test_net)
                else "Local simulated threat-intel store."
            ),
        }
    else:
        finding = {
            "ip_address": ip_str,
            "ip_scope": ip_scope,
            "is_test_net": is_test_net,
            "reputation": "unknown",
            "threat_category": "unlisted",
            "intel_confidence": 0.0,
            "data_source": "simulated_threat_intel_absent",
            "notes": (
                "RFC 5737 TEST-NET address with no seeded intel record."
                if is_test_net
                else "No local simulated threat-intel record found."
            ),
            "simulated_disclaimer": (
                "RFC 5737 TEST-NET simulated fixture only; not real public IP reputation."
                if is_test_net
                else "Local simulated threat-intel store."
            ),
        }

    reputation = str(finding["reputation"])
    if reputation == "malicious":
        classification = EvidenceClassification.MALICIOUS_INDICATOR
    elif reputation == "suspicious":
        classification = EvidenceClassification.SUSPICIOUS_INDICATOR
    elif reputation in {"allowlisted", "benign"} or ip_scope == "loopback":
        classification = EvidenceClassification.BENIGN_CONTEXT
    else:
        classification = EvidenceClassification.CORROBORATING_TELEMETRY

    return ToolResult(
        success=True,
        tool_name="lookup_ip_reputation",
        data=finding,
        evidence_drafts=[
            EvidenceDraft(
                source_tool="lookup_ip_reputation",
                structured_finding=finding,
                classification=classification,
                deduplication_key=f"lookup_ip_reputation:{ip_str}",
            )
        ],
    )


def _handle_get_user_profile_and_sessions(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, GetUserProfileArgs)
    user_row = ctx.conn.execute(
        """
        SELECT username, role, department, mfa_enabled, is_suspended, is_protected
        FROM sim_users
        WHERE username = ?;
        """,
        (args.username,),
    ).fetchone()

    sessions = ctx.conn.execute(
        """
        SELECT session_id, username, source_ip, status, created_at
        FROM sim_sessions
        WHERE username = ?
        ORDER BY created_at DESC;
        """,
        (args.username,),
    ).fetchall()
    session_list = [dict(s) for s in sessions]
    active_sessions = [s for s in session_list if s["status"] == "active"]

    if user_row is None:
        finding: dict[str, object] = {
            "username": args.username,
            "found": False,
            "role": "unknown",
            "mfa_enabled": None,
            "is_suspended": False,
            "is_protected": False,
            "active_session_count": len(active_sessions),
            "active_session_ips": sorted({str(s["source_ip"]) for s in active_sessions}),
        }
        classification = EvidenceClassification.SUSPICIOUS_INDICATOR
    else:
        finding = {
            "username": user_row["username"],
            "found": True,
            "role": user_row["role"],
            "department": user_row["department"],
            "mfa_enabled": bool(user_row["mfa_enabled"]),
            "is_suspended": bool(user_row["is_suspended"]),
            "is_protected": bool(user_row["is_protected"]),
            "active_session_count": len(active_sessions),
            "active_session_ips": sorted({str(s["source_ip"]) for s in active_sessions}),
        }
        if user_row["role"] == "admin" or not bool(user_row["mfa_enabled"]):
            classification = EvidenceClassification.SUSPICIOUS_INDICATOR
        else:
            classification = EvidenceClassification.BENIGN_CONTEXT

    return ToolResult(
        success=True,
        tool_name="get_user_profile_and_sessions",
        data={**finding, "sessions": session_list},
        evidence_drafts=[
            EvidenceDraft(
                source_tool="get_user_profile_and_sessions",
                structured_finding=finding,
                classification=classification,
                deduplication_key=f"user_profile:{args.username}",
            )
        ],
    )


def _handle_inspect_auth_and_host_logs(args: BaseModel, ctx: ToolExecutionContext) -> ToolResult:
    assert isinstance(args, InspectTelemetryArgs)
    correlation = correlate_telemetry(
        ctx.conn,
        anchor_timestamp=ctx.event.timestamp,
        username=args.username,
        source_ip=args.source_ip,
        window_minutes=args.window_minutes,
        incident_source_ip=ctx.event.source_ip,
    )

    finding = {
        "queried_username": args.username,
        "queried_source_ip": args.source_ip,
        "incident_source_ip": ctx.event.source_ip,
        "window_minutes": args.window_minutes,
        "matched_log_count": correlation["matched_log_count"],
        "failure_count": correlation["failure_count"],
        "success_count": correlation["success_count"],
        "distinct_users": correlation["distinct_users"],
        "distinct_ips": correlation["distinct_ips"],
        "same_user_other_ips": correlation["same_user_other_ips"],
        "same_user_other_ip_log_count": correlation["same_user_other_ip_log_count"],
        "failed_login_burst": correlation["failed_login_burst"],
        "password_spray_detected": correlation["password_spray_detected"],
        "success_after_failure": correlation["success_after_failure"],
        "privilege_action_detected": correlation["privilege_action_detected"],
        "mfa_clean_login": correlation["mfa_clean_login"],
        "per_ip_breakdown": correlation["per_ip_breakdown"],
        "per_user_breakdown": correlation["per_user_breakdown"],
    }

    if correlation["privilege_action_detected"] or (
        correlation["password_spray_detected"] and correlation["success_after_failure"]
    ):
        classification = EvidenceClassification.MALICIOUS_INDICATOR
    elif correlation["failed_login_burst"] or correlation["password_spray_detected"] or correlation["success_after_failure"]:
        classification = EvidenceClassification.SUSPICIOUS_INDICATOR
    elif correlation["mfa_clean_login"]:
        classification = EvidenceClassification.BENIGN_CONTEXT
    else:
        classification = EvidenceClassification.CORROBORATING_TELEMETRY

    dedup_key = f"telemetry:{args.username or '*'}:{args.source_ip or '*'}:{args.window_minutes}"
    tool_data: dict[str, object] = {
        **finding,
        "direct_logs_truncated": bool(correlation["direct_logs_truncated"]),
        "other_ip_context_logs_truncated": bool(
            correlation["other_ip_context_logs_truncated"]
        ),
        "logs": correlation["logs"],
        "other_ip_context_logs": correlation["other_ip_context_logs"],
    }
    if tool_data["direct_logs_truncated"] or tool_data["other_ip_context_logs_truncated"]:
        tool_data["log_truncation_notice"] = (
            "Detailed telemetry rows were capped (25 direct logs / 15 context logs); "
            "summary counts reflect all matched logs."
        )
    return ToolResult(
        success=True,
        tool_name="inspect_auth_and_host_logs",
        data=tool_data,
        evidence_drafts=[
            EvidenceDraft(
                source_tool="inspect_auth_and_host_logs",
                structured_finding=finding,
                classification=classification,
                deduplication_key=dedup_key,
            )
        ],
    )


def register_intel_tools(registry: ToolRegistry) -> None:
    """Register all read-only investigation and correlation tools."""
    registry.register(
        ToolSpec(
            name="query_event_history",
            description="Search historical ingested security events by source_ip and/or username.",
            args_model=QueryEventHistoryArgs,
            category=ToolCategory.READ_ONLY,
            handler=_handle_query_event_history,
        )
    )
    registry.register(
        ToolSpec(
            name="lookup_ip_reputation",
            description=(
                "Check simulated threat intelligence for an IP address. "
                "Treats RFC 5737 TEST-NET ranges strictly as simulated test fixtures."
            ),
            args_model=LookupIPReputationArgs,
            category=ToolCategory.READ_ONLY,
            handler=_handle_lookup_ip_reputation,
        )
    )
    registry.register(
        ToolSpec(
            name="get_user_profile_and_sessions",
            description="Retrieve simulated IAM user profile (role, MFA, protected status) and active sessions.",
            args_model=GetUserProfileArgs,
            category=ToolCategory.READ_ONLY,
            handler=_handle_get_user_profile_and_sessions,
        )
    )
    registry.register(
        ToolSpec(
            name="inspect_auth_and_host_logs",
            description=(
                "Inspect and correlate simulated authentication and host telemetry logs "
                "around the event timestamp for bursts, password sprays, and privilege changes."
            ),
            args_model=InspectTelemetryArgs,
            category=ToolCategory.READ_ONLY,
            handler=_handle_inspect_auth_and_host_logs,
        )
    )
