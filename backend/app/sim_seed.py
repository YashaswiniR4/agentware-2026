"""Deterministic simulated SOC environment data and scenario definitions.

All IP addresses from 198.51.100.0/24 (TEST-NET-2) and 203.0.113.0/24 (TEST-NET-3)
are RFC 5737 documentation/test ranges used strictly as simulated test fixtures,
never as real public IP reputation data.
"""

import os
import sqlite3
from datetime import datetime, timezone

SCENARIO_EVENTS: list[dict[str, object]] = [
    {
        "scenario_id": "benign_login",
        "title": "Benign Login Activity",
        "event": {
            "event_id": "evt-scenario-benign-001",
            "event_type": "vpn_login_anomaly_check",
            "source_ip": "198.51.100.10",
            "username": "alice",
            "timestamp": "2026-11-28T09:15:00Z",
            "description": "Routine login alert flagged for out-of-region check from corporate VPN egress.",
            "severity": "low",
        },
    },
    {
        "scenario_id": "failed_login_burst",
        "title": "Suspicious Failed-Login Burst",
        "event": {
            "event_id": "evt-scenario-burst-002",
            "event_type": "brute_force_login",
            "source_ip": "203.0.113.77",
            "username": "bob",
            "timestamp": "2026-11-28T09:30:00Z",
            "description": "Burst of repeated failed SSH login attempts targeting finance user bob.",
            "severity": "high",
        },
    },
    {
        "scenario_id": "password_spray_success",
        "title": "Password Spraying Followed by Successful Login",
        "event": {
            "event_id": "evt-scenario-spray-003",
            "event_type": "password_spray_compromise",
            "source_ip": "198.51.100.200",
            "username": "carol",
            "timestamp": "2026-11-28T09:45:00Z",
            "description": "Multiple accounts failed authentication from same TEST-NET source followed by successful login on carol.",
            "severity": "high",
        },
    },
    {
        "scenario_id": "privileged_compromise",
        "title": "Privileged Account Compromise",
        "event": {
            "event_id": "evt-scenario-priv-004",
            "event_type": "privileged_account_anomaly",
            "source_ip": "203.0.113.99",
            "username": "secadmin",
            "timestamp": "2026-11-28T10:00:00Z",
            "description": "Privileged administrator login from suspicious external TEST-NET IP followed by IAM role modification.",
            "severity": "critical",
        },
    },
]

_SEED_USERS = [
    ("alice", "standard", "engineering", 1, 0, 0),
    ("bob", "standard", "finance", 1, 0, 0),
    ("carol", "standard", "operations", 0, 0, 0),
    ("dave", "standard", "sales", 1, 0, 0),
    ("secadmin", "admin", "security", 1, 0, 0),
    ("system", "system", "platform", 1, 0, 1),
]

_SEED_SESSIONS = [
    ("sess-alice-vpn", "alice", "198.51.100.10", "active", "2026-11-28T09:15:00+00:00"),
    ("sess-bob-office", "bob", "198.51.100.10", "active", "2026-11-28T08:00:00+00:00"),
    ("sess-carol-spray", "carol", "198.51.100.200", "active", "2026-11-28T09:45:05+00:00"),
    ("sess-secadmin-priv", "secadmin", "203.0.113.99", "active", "2026-11-28T10:00:05+00:00"),
]

_SEED_FIREWALL_RULES = [
    (
        "fw-allow-corp-vpn",
        "198.51.100.10",
        "allow",
        "Simulated corporate VPN gateway (RFC 5737 TEST-NET-2 fixture)",
        1,
        "2026-11-28T00:00:00+00:00",
    ),
]

_SEED_THREAT_INTEL_IPS = [
    (
        "198.51.100.10",
        "allowlisted",
        "corporate_vpn_gateway_sim",
        0.98,
        1,
        "simulated_test_net_seed",
        "Simulated RFC 5737 TEST-NET-2 corporate VPN fixture; NOT real public IP reputation.",
    ),
    (
        "203.0.113.77",
        "malicious",
        "brute_force_scanner_sim",
        0.90,
        1,
        "simulated_test_net_seed",
        "Simulated RFC 5737 TEST-NET-3 brute-force scanner fixture; NOT real public IP reputation.",
    ),
    (
        "198.51.100.200",
        "malicious",
        "password_spray_actor_sim",
        0.92,
        1,
        "simulated_test_net_seed",
        "Simulated RFC 5737 TEST-NET-2 password-spray actor fixture; NOT real public IP reputation.",
    ),
    (
        "203.0.113.99",
        "malicious",
        "privileged_intrusion_actor_sim",
        0.95,
        1,
        "simulated_test_net_seed",
        "Simulated RFC 5737 TEST-NET-3 intrusion actor fixture; NOT real public IP reputation.",
    ),
]

_SEED_TELEMETRY_LOGS = [
    # Scenario 1: Benign login activity
    (
        "log-benign-001",
        "2026-11-28T09:14:55+00:00",
        "alice",
        "198.51.100.10",
        "mfa_challenge",
        "success",
        "sso-gateway",
        "Hardware MFA token verified via simulated corporate VPN.",
    ),
    (
        "log-benign-002",
        "2026-11-28T09:15:00+00:00",
        "alice",
        "198.51.100.10",
        "portal_login",
        "success",
        "internal-portal",
        "Normal working-hours login from allowlisted VPN gateway.",
    ),
    # Scenario 2: Suspicious failed-login burst (no compromise)
    (
        "log-burst-001",
        "2026-11-28T09:28:10+00:00",
        "bob",
        "203.0.113.77",
        "ssh_login",
        "failure",
        "bastion-01",
        "Invalid SSH password attempt 1/6.",
    ),
    (
        "log-burst-002",
        "2026-11-28T09:28:30+00:00",
        "bob",
        "203.0.113.77",
        "ssh_login",
        "failure",
        "bastion-01",
        "Invalid SSH password attempt 2/6.",
    ),
    (
        "log-burst-003",
        "2026-11-28T09:28:50+00:00",
        "bob",
        "203.0.113.77",
        "ssh_login",
        "failure",
        "bastion-01",
        "Invalid SSH password attempt 3/6.",
    ),
    (
        "log-burst-004",
        "2026-11-28T09:29:15+00:00",
        "bob",
        "203.0.113.77",
        "ssh_login",
        "failure",
        "bastion-01",
        "Invalid SSH password attempt 4/6.",
    ),
    (
        "log-burst-005",
        "2026-11-28T09:29:40+00:00",
        "bob",
        "203.0.113.77",
        "ssh_login",
        "failure",
        "bastion-01",
        "Invalid SSH password attempt 5/6.",
    ),
    (
        "log-burst-006",
        "2026-11-28T09:30:00+00:00",
        "bob",
        "203.0.113.77",
        "ssh_login",
        "failure",
        "bastion-01",
        "Invalid SSH password attempt 6/6; account did not authenticate.",
    ),
    # Scenario 3: Password spraying followed by successful login
    (
        "log-spray-001",
        "2026-11-28T09:41:00+00:00",
        "bob",
        "198.51.100.200",
        "sso_login",
        "failure",
        "sso-gateway",
        "Password spray failure targeting bob.",
    ),
    (
        "log-spray-002",
        "2026-11-28T09:42:00+00:00",
        "dave",
        "198.51.100.200",
        "sso_login",
        "failure",
        "sso-gateway",
        "Password spray failure targeting dave.",
    ),
    (
        "log-spray-003",
        "2026-11-28T09:43:00+00:00",
        "carol",
        "198.51.100.200",
        "sso_login",
        "failure",
        "sso-gateway",
        "Password spray failure targeting carol.",
    ),
    (
        "log-spray-004",
        "2026-11-28T09:44:30+00:00",
        "carol",
        "198.51.100.200",
        "sso_login",
        "failure",
        "sso-gateway",
        "Second password spray failure targeting carol.",
    ),
    (
        "log-spray-005",
        "2026-11-28T09:45:00+00:00",
        "carol",
        "198.51.100.200",
        "sso_login",
        "success",
        "sso-gateway",
        "Successful login without MFA after spray attempts.",
    ),
    # Scenario 4: Privileged account compromise
    (
        "log-priv-001",
        "2026-11-28T09:58:00+00:00",
        "secadmin",
        "203.0.113.99",
        "admin_login",
        "failure",
        "iam-console",
        "Failed privileged login from suspicious external TEST-NET IP.",
    ),
    (
        "log-priv-002",
        "2026-11-28T10:00:00+00:00",
        "secadmin",
        "203.0.113.99",
        "admin_login",
        "success",
        "iam-console",
        "Privileged login succeeded from suspicious external TEST-NET IP.",
    ),
    (
        "log-priv-003",
        "2026-11-28T10:01:00+00:00",
        "secadmin",
        "203.0.113.99",
        "iam_role_modify",
        "success",
        "iam-policy-api",
        "Granted temporary wildcard administrative policy to external automation role.",
    ),
]


def ensure_system_controls(conn: sqlite3.Connection) -> None:
    """Ensure the emergency_stop control record exists without overwriting user changes."""
    default_enabled = 1 if os.getenv("EMERGENCY_STOP_DEFAULT", "false").strip().lower() == "true" else 0
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT OR IGNORE INTO system_controls (control_key, enabled, reason, updated_by, updated_at)
        VALUES ('emergency_stop', ?, 'Initial startup default', 'system', ?);
        """,
        (default_enabled, now_iso),
    )


def seed_simulated_environment(conn: sqlite3.Connection, *, force_reset: bool = False) -> None:
    """Populate simulated SOC tables idempotently (never inserts into security_events unless requested)."""
    if force_reset:
        conn.execute("DELETE FROM sim_sessions;")
        conn.execute("DELETE FROM sim_firewall_rules;")
        conn.execute("DELETE FROM sim_threat_intel_ips;")
        conn.execute("DELETE FROM sim_telemetry_logs;")
        conn.execute("DELETE FROM sim_users;")

    insert_verb = "INSERT OR REPLACE" if force_reset else "INSERT OR IGNORE"

    conn.executemany(
        f"""
        {insert_verb} INTO sim_users (username, role, department, mfa_enabled, is_suspended, is_protected)
        VALUES (?, ?, ?, ?, ?, ?);
        """,
        _SEED_USERS,
    )
    conn.executemany(
        f"""
        {insert_verb} INTO sim_sessions (session_id, username, source_ip, status, created_at)
        VALUES (?, ?, ?, ?, ?);
        """,
        _SEED_SESSIONS,
    )
    conn.executemany(
        f"""
        {insert_verb} INTO sim_firewall_rules (rule_id, ip_address, action, reason, active, created_at)
        VALUES (?, ?, ?, ?, ?, ?);
        """,
        _SEED_FIREWALL_RULES,
    )
    conn.executemany(
        f"""
        {insert_verb} INTO sim_threat_intel_ips (
            ip_address, reputation, threat_category, confidence, is_test_net, data_source, notes
        )
        VALUES (?, ?, ?, ?, ?, ?, ?);
        """,
        _SEED_THREAT_INTEL_IPS,
    )
    conn.executemany(
        f"""
        {insert_verb} INTO sim_telemetry_logs (
            log_id, event_time, username, source_ip, action, outcome, resource, details
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """,
        _SEED_TELEMETRY_LOGS,
    )
    ensure_system_controls(conn)
    conn.commit()


def seed_scenario_security_events(conn: sqlite3.Connection) -> list[str]:
    """Insert the four reproducible scenario events into security_events idempotently."""
    now_iso = datetime.now(timezone.utc).isoformat()
    inserted_ids: list[str] = []
    for scenario in SCENARIO_EVENTS:
        ev = scenario["event"]
        assert isinstance(ev, dict)
        conn.execute(
            """
            INSERT OR IGNORE INTO security_events (
                event_id, event_type, source_ip, username, timestamp, description, severity, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                ev["event_id"],
                ev["event_type"],
                ev["source_ip"],
                ev["username"],
                ev["timestamp"],
                ev["description"],
                ev["severity"],
                now_iso,
            ),
        )
        inserted_ids.append(str(ev["event_id"]))
    conn.commit()
    return inserted_ids
