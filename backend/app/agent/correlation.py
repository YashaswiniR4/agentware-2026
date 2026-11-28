"""Deterministic correlation helpers over security events and simulated telemetry."""

import sqlite3
from datetime import datetime, timedelta, timezone


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def correlate_telemetry(
    conn: sqlite3.Connection,
    *,
    anchor_timestamp: datetime,
    username: str | None = None,
    source_ip: str | None = None,
    window_minutes: int = 60,
) -> dict[str, object]:
    """Correlate simulated auth/host logs and security events within a time window."""
    anchor_utc = (
        anchor_timestamp.replace(tzinfo=timezone.utc)
        if anchor_timestamp.tzinfo is None
        else anchor_timestamp.astimezone(timezone.utc)
    )
    start_iso = (anchor_utc - timedelta(minutes=window_minutes)).isoformat()
    end_iso = (anchor_utc + timedelta(minutes=window_minutes)).isoformat()

    conditions = ["event_time >= ? AND event_time <= ?"]
    params: list[object] = [start_iso, end_iso]
    if username and source_ip:
        conditions.append("(username = ? OR source_ip = ?)")
        params.extend([username, source_ip])
    elif username:
        conditions.append("username = ?")
        params.append(username)
    elif source_ip:
        conditions.append("source_ip = ?")
        params.append(source_ip)

    where_sql = " AND ".join(conditions)
    rows = conn.execute(
        f"""
        SELECT log_id, event_time, username, source_ip, action, outcome, resource, details
        FROM sim_telemetry_logs
        WHERE {where_sql}
        ORDER BY event_time ASC;
        """,
        params,
    ).fetchall()

    logs = [dict(row) for row in rows]
    failure_count = sum(1 for log in logs if log["outcome"] == "failure")
    success_count = sum(1 for log in logs if log["outcome"] == "success")
    distinct_users = sorted({str(log["username"]) for log in logs})
    distinct_ips = sorted({str(log["source_ip"]) for log in logs})

    # Detect failure burst without compromise
    ip_failures = [
        log for log in logs
        if log["outcome"] == "failure" and (not source_ip or log["source_ip"] == source_ip)
    ]
    failed_login_burst = len(ip_failures) >= 4

    # Detect password spraying (same IP failing against >= 2 distinct users)
    spray_targets_by_ip: dict[str, set[str]] = {}
    for log in logs:
        if log["outcome"] == "failure":
            spray_targets_by_ip.setdefault(str(log["source_ip"]), set()).add(str(log["username"]))
    password_spray_detected = any(len(users) >= 2 for users in spray_targets_by_ip.values())

    # Detect failure followed chronologically by success for a matching user or IP
    first_failure_time: datetime | None = None
    success_after_failure = False
    for log in logs:
        ts = _parse_iso(str(log["event_time"]))
        if log["outcome"] == "failure" and first_failure_time is None:
            first_failure_time = ts
        elif (
            log["outcome"] == "success"
            and first_failure_time is not None
            and ts >= first_failure_time
        ):
            success_after_failure = True

    privilege_actions = [
        log for log in logs
        if str(log["action"]) in {"iam_role_modify", "privilege_escalation", "policy_override"}
        and log["outcome"] == "success"
    ]
    privilege_action_detected = len(privilege_actions) > 0

    mfa_clean_login = (
        failure_count == 0
        and success_count > 0
        and any("mfa" in str(log["action"]).lower() for log in logs)
    )

    return {
        "window_minutes": window_minutes,
        "matched_log_count": len(logs),
        "failure_count": failure_count,
        "success_count": success_count,
        "distinct_users": distinct_users,
        "distinct_ips": distinct_ips,
        "failed_login_burst": failed_login_burst,
        "password_spray_detected": password_spray_detected,
        "success_after_failure": success_after_failure,
        "privilege_action_detected": privilege_action_detected,
        "mfa_clean_login": mfa_clean_login,
        "logs": logs[:25],
    }
