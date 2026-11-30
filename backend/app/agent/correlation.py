"""Deterministic correlation helpers over security events and simulated telemetry."""

import sqlite3
from datetime import datetime, timedelta, timezone

_MAX_FUTURE_SKEW_MINUTES = 5
_PRIVILEGE_ACTIONS = {"iam_role_modify", "privilege_escalation", "policy_override"}


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _has_success_after_failure_for_group(logs: list[dict[str, object]]) -> bool:
    first_failure_by_user: dict[str, datetime] = {}
    for log in logs:
        uname = str(log["username"])
        ts = _parse_iso(str(log["event_time"]))
        if log["outcome"] == "failure":
            first_failure_by_user.setdefault(uname, ts)
        elif log["outcome"] == "success":
            fail_ts = first_failure_by_user.get(uname)
            if fail_ts is not None and ts >= fail_ts:
                return True
    return False


def _summarize_ip_logs(
    ip_address: str,
    logs: list[dict[str, object]],
    *,
    is_direct_scope: bool,
) -> dict[str, object]:
    """Summarize attack and auth signals strictly for a single source IP."""
    failures = [log for log in logs if log["outcome"] == "failure"]
    successes = [log for log in logs if log["outcome"] == "success"]
    distinct_users = sorted({str(log["username"]) for log in logs})
    failing_users = {str(log["username"]) for log in failures}
    privilege_actions = [
        log
        for log in logs
        if str(log["action"]) in _PRIVILEGE_ACTIONS and log["outcome"] == "success"
    ]
    mfa_clean = (
        len(failures) == 0
        and len(successes) > 0
        and any("mfa" in str(log["action"]).lower() for log in logs)
    )
    return {
        "ip_address": ip_address,
        "scope": "direct_incident_source" if is_direct_scope else "same_user_other_ip",
        "matched_log_count": len(logs),
        "failure_count": len(failures),
        "success_count": len(successes),
        "distinct_users": distinct_users,
        "failed_login_burst": len(failures) >= 4,
        "password_spray_detected": len(failing_users) >= 2,
        "success_after_failure": _has_success_after_failure_for_group(logs),
        "privilege_action_detected": len(privilege_actions) > 0,
        "mfa_clean_login": mfa_clean,
    }


def _summarize_user_logs(username: str, logs: list[dict[str, object]]) -> dict[str, object]:
    """Summarize compromise and authentication signals strictly for a single username."""
    failures = [log for log in logs if log["outcome"] == "failure"]
    successes = [log for log in logs if log["outcome"] == "success"]
    distinct_ips = sorted({str(log["source_ip"]) for log in logs})
    privilege_actions = [
        log
        for log in logs
        if str(log["action"]) in _PRIVILEGE_ACTIONS and log["outcome"] == "success"
    ]
    mfa_clean = (
        len(failures) == 0
        and len(successes) > 0
        and any("mfa" in str(log["action"]).lower() for log in logs)
    )
    return {
        "username": username,
        "matched_log_count": len(logs),
        "failure_count": len(failures),
        "success_count": len(successes),
        "distinct_ips": distinct_ips,
        "success_after_failure": _has_success_after_failure_for_group(logs),
        "privilege_action_detected": len(privilege_actions) > 0,
        "mfa_clean_login": mfa_clean,
    }


def correlate_telemetry(
    conn: sqlite3.Connection,
    *,
    anchor_timestamp: datetime,
    username: str | None = None,
    source_ip: str | None = None,
    window_minutes: int = 60,
    incident_source_ip: str | None = None,
) -> dict[str, object]:
    """Correlate simulated auth/host logs within bounded event time and strict IP isolation."""
    anchor_utc = (
        anchor_timestamp.replace(tzinfo=timezone.utc)
        if anchor_timestamp.tzinfo is None
        else anchor_timestamp.astimezone(timezone.utc)
    )
    lookahead_minutes = min(window_minutes, _MAX_FUTURE_SKEW_MINUTES)
    start_iso = (anchor_utc - timedelta(minutes=window_minutes)).isoformat()
    end_iso = (anchor_utc + timedelta(minutes=lookahead_minutes)).isoformat()

    direct_conditions = ["event_time >= ? AND event_time <= ?"]
    direct_params: list[object] = [start_iso, end_iso]
    if source_ip:
        direct_conditions.append("source_ip = ?")
        direct_params.append(source_ip)
    elif username:
        direct_conditions.append("username = ?")
        direct_params.append(username)

    direct_rows = conn.execute(
        f"""
        SELECT log_id, event_time, username, source_ip, action, outcome, resource, details
        FROM sim_telemetry_logs
        WHERE {' AND '.join(direct_conditions)}
        ORDER BY event_time ASC;
        """,
        direct_params,
    ).fetchall()
    direct_logs = [dict(row) for row in direct_rows]

    other_ip_context_logs: list[dict[str, object]] = []
    if source_ip and username:
        # Surface other IPs touching the user separately so they never pollute direct IP metrics.
        ctx_rows = conn.execute(
            """
            SELECT log_id, event_time, username, source_ip, action, outcome, resource, details
            FROM sim_telemetry_logs
            WHERE event_time >= ? AND event_time <= ? AND username = ? AND source_ip != ?
            ORDER BY event_time ASC;
            """,
            (start_iso, end_iso, username, source_ip),
        ).fetchall()
        other_ip_context_logs = [dict(row) for row in ctx_rows]

    # Per-IP attribution across direct and associated context logs
    effective_direct_ip = source_ip or incident_source_ip
    logs_by_ip: dict[str, list[dict[str, object]]] = {}
    for log in direct_logs:
        logs_by_ip.setdefault(str(log["source_ip"]), []).append(log)
    for log in other_ip_context_logs:
        logs_by_ip.setdefault(str(log["source_ip"]), []).append(log)

    per_ip_breakdown: dict[str, dict[str, object]] = {}
    for ip_addr, ip_logs in sorted(logs_by_ip.items()):
        is_direct = (
            ip_addr == effective_direct_ip
            if effective_direct_ip is not None
            else (not other_ip_context_logs or any(l in direct_logs for l in ip_logs))
        )
        per_ip_breakdown[ip_addr] = _summarize_ip_logs(
            ip_addr,
            ip_logs,
            is_direct_scope=is_direct,
        )

    # Per-user attribution across direct logs (and same-user context when scoped)
    logs_by_user: dict[str, list[dict[str, object]]] = {}
    for log in direct_logs:
        logs_by_user.setdefault(str(log["username"]), []).append(log)
    for log in other_ip_context_logs:
        logs_by_user.setdefault(str(log["username"]), []).append(log)

    per_user_breakdown: dict[str, dict[str, object]] = {
        uname: _summarize_user_logs(uname, u_logs)
        for uname, u_logs in sorted(logs_by_user.items())
    }

    # Direct incident/queried metrics computed strictly from direct_logs without cross-IP inflation
    failure_count = sum(1 for log in direct_logs if log["outcome"] == "failure")
    success_count = sum(1 for log in direct_logs if log["outcome"] == "success")
    distinct_users = sorted({str(log["username"]) for log in direct_logs})
    distinct_ips = sorted({str(log["source_ip"]) for log in direct_logs})
    same_user_other_ips = sorted({str(log["source_ip"]) for log in other_ip_context_logs})

    direct_ip_keys = set(distinct_ips)
    failed_login_burst = any(
        bool(per_ip_breakdown[ip]["failed_login_burst"]) for ip in direct_ip_keys
    )
    password_spray_detected = any(
        bool(per_ip_breakdown[ip]["password_spray_detected"]) for ip in direct_ip_keys
    )
    success_after_failure = any(
        _has_success_after_failure_for_group(
            [log for log in direct_logs if str(log["source_ip"]) == ip]
        )
        for ip in direct_ip_keys
    )
    privilege_action_detected = any(
        str(log["action"]) in _PRIVILEGE_ACTIONS and log["outcome"] == "success"
        for log in direct_logs
    )
    mfa_clean_login = (
        failure_count == 0
        and success_count > 0
        and any("mfa" in str(log["action"]).lower() for log in direct_logs)
    )

    direct_logs_truncated = len(direct_logs) > 25
    other_logs_truncated = len(other_ip_context_logs) > 15

    return {
        "window_minutes": window_minutes,
        "lookahead_minutes": lookahead_minutes,
        "matched_log_count": len(direct_logs),
        "failure_count": failure_count,
        "success_count": success_count,
        "distinct_users": distinct_users,
        "distinct_ips": distinct_ips,
        "same_user_other_ips": same_user_other_ips,
        "same_user_other_ip_log_count": len(other_ip_context_logs),
        "failed_login_burst": failed_login_burst,
        "password_spray_detected": password_spray_detected,
        "success_after_failure": success_after_failure,
        "privilege_action_detected": privilege_action_detected,
        "mfa_clean_login": mfa_clean_login,
        "per_ip_breakdown": per_ip_breakdown,
        "per_user_breakdown": per_user_breakdown,
        "direct_logs_truncated": direct_logs_truncated,
        "other_ip_context_logs_truncated": other_logs_truncated,
        "logs": direct_logs[:25],
        "other_ip_context_logs": other_ip_context_logs[:15],
    }
