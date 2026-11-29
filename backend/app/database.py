"""SQLite persistence layer and database helpers."""

import json
import os
import sqlite3
import uuid
from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path

from app.models import (
    ActionRequestResponse,
    ActionStatus,
    AIInterpretationSection,
    EmergencyStopResponse,
    EvidenceClassification,
    EvidenceItemResponse,
    IncidentReportResponse,
    InvestigationResponse,
    InvestigationStatus,
    InvestigationStepResponse,
    InvestigationVerdict,
    ObservedFactsSection,
    PolicyDecision,
    ScoreBreakdown,
    SecurityEventCreate,
    SecurityEventResponse,
    SeverityLevel,
    StepType,
)

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "security_events.db"


def get_db_path() -> Path:
    """Resolve the SQLite file path from SQLITE_DB_PATH or fall back to default."""
    configured_path = os.getenv("SQLITE_DB_PATH", "").strip()
    if configured_path:
        return Path(configured_path)
    return DEFAULT_DB_PATH


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with row access by column name."""
    target_path = db_path or get_db_path()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Create database tables and indexes if they do not exist."""
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE CHECK (length(trim(event_id)) > 0),
                event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
                source_ip TEXT NOT NULL CHECK (length(trim(source_ip)) > 0),
                username TEXT NOT NULL CHECK (length(trim(username)) > 0),
                timestamp TEXT NOT NULL CHECK (length(trim(timestamp)) > 0),
                description TEXT NOT NULL CHECK (length(trim(description)) > 0),
                severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
                created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0)
            );

            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp
                ON security_events (timestamp DESC);

            CREATE INDEX IF NOT EXISTS idx_security_events_severity
                ON security_events (severity);

            CREATE TABLE IF NOT EXISTS investigations (
                investigation_id TEXT PRIMARY KEY CHECK (length(trim(investigation_id)) > 0),
                event_id TEXT NOT NULL REFERENCES security_events(event_id),
                status TEXT NOT NULL CHECK (
                    status IN ('running', 'awaiting_approval', 'completed', 'failed')
                ),
                reasoner_mode TEXT NOT NULL CHECK (length(trim(reasoner_mode)) > 0),
                threat_score INTEGER CHECK (threat_score IS NULL OR (threat_score BETWEEN 0 AND 100)),
                verdict TEXT CHECK (
                    verdict IS NULL OR verdict IN (
                        'false_positive',
                        'suspicious_monitor',
                        'confirmed_threat_contained',
                        'escalated_for_approval',
                        'inconclusive'
                    )
                ),
                confidence REAL CHECK (confidence IS NULL OR (confidence BETWEEN 0.0 AND 1.0)),
                iteration_count INTEGER NOT NULL DEFAULT 0,
                tool_call_count INTEGER NOT NULL DEFAULT 0,
                error_message TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_investigations_event_id
                ON investigations (event_id);

            CREATE INDEX IF NOT EXISTS idx_investigations_status
                ON investigations (status);

            CREATE TABLE IF NOT EXISTS investigation_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id),
                step_number INTEGER NOT NULL CHECK (step_number >= 1),
                step_type TEXT NOT NULL CHECK (
                    step_type IN (
                        'decision_summary',
                        'tool_call',
                        'tool_observation',
                        'policy_decision',
                        'approval_requested',
                        'approval_decision',
                        'verification',
                        'report_generated',
                        'error'
                    )
                ),
                decision_summary TEXT NOT NULL CHECK (length(trim(decision_summary)) > 0),
                tool_name TEXT,
                tool_input_json TEXT,
                tool_observation_json TEXT,
                evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                policy_decision TEXT,
                approval_decision TEXT,
                verification_result_json TEXT,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE (investigation_id, step_number)
            );

            CREATE TABLE IF NOT EXISTS evidence_items (
                evidence_id TEXT PRIMARY KEY CHECK (length(trim(evidence_id)) > 0),
                investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id),
                event_id TEXT NOT NULL REFERENCES security_events(event_id),
                source_tool TEXT NOT NULL CHECK (length(trim(source_tool)) > 0),
                timestamp TEXT NOT NULL,
                structured_finding_json TEXT NOT NULL,
                classification TEXT NOT NULL CHECK (
                    classification IN (
                        'benign_context',
                        'suspicious_indicator',
                        'malicious_indicator',
                        'corroborating_telemetry',
                        'containment_state'
                    )
                ),
                deduplication_key TEXT NOT NULL CHECK (length(trim(deduplication_key)) > 0),
                UNIQUE (investigation_id, deduplication_key)
            );

            CREATE TABLE IF NOT EXISTS action_requests (
                action_id TEXT PRIMARY KEY CHECK (length(trim(action_id)) > 0),
                investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id),
                tool_name TEXT NOT NULL CHECK (length(trim(tool_name)) > 0),
                target_entity TEXT NOT NULL CHECK (length(trim(target_entity)) > 0),
                arguments_json TEXT NOT NULL,
                policy_decision TEXT NOT NULL CHECK (
                    policy_decision IN ('permitted', 'requires_approval', 'denied')
                ),
                policy_reason TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN (
                        'pending_approval',
                        'approved',
                        'rejected',
                        'executed',
                        'verified',
                        'denied',
                        'failed'
                    )
                ),
                reviewer TEXT,
                decision_reason TEXT,
                verification_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_action_requests_investigation
                ON action_requests (investigation_id);

            CREATE TABLE IF NOT EXISTS incident_reports (
                report_id TEXT PRIMARY KEY CHECK (length(trim(report_id)) > 0),
                investigation_id TEXT NOT NULL UNIQUE REFERENCES investigations(investigation_id),
                event_id TEXT NOT NULL REFERENCES security_events(event_id),
                threat_score INTEGER NOT NULL CHECK (threat_score BETWEEN 0 AND 100),
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
                score_breakdown_json TEXT NOT NULL,
                uncertainty_notes_json TEXT NOT NULL,
                observed_facts_json TEXT NOT NULL,
                ai_interpretation_json TEXT NOT NULL,
                markdown_report TEXT NOT NULL,
                generated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS system_controls (
                control_key TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                reason TEXT NOT NULL,
                updated_by TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sim_users (
                username TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                department TEXT NOT NULL,
                mfa_enabled INTEGER NOT NULL CHECK (mfa_enabled IN (0, 1)),
                is_suspended INTEGER NOT NULL CHECK (is_suspended IN (0, 1)),
                is_protected INTEGER NOT NULL CHECK (is_protected IN (0, 1))
            );

            CREATE TABLE IF NOT EXISTS sim_sessions (
                session_id TEXT PRIMARY KEY,
                username TEXT NOT NULL REFERENCES sim_users(username),
                source_ip TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sim_firewall_rules (
                rule_id TEXT PRIMARY KEY,
                ip_address TEXT NOT NULL UNIQUE,
                action TEXT NOT NULL CHECK (action IN ('block', 'allow')),
                reason TEXT NOT NULL,
                active INTEGER NOT NULL CHECK (active IN (0, 1)),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sim_threat_intel_ips (
                ip_address TEXT PRIMARY KEY,
                reputation TEXT NOT NULL CHECK (
                    reputation IN ('allowlisted', 'benign', 'suspicious', 'malicious')
                ),
                threat_category TEXT NOT NULL,
                confidence REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
                is_test_net INTEGER NOT NULL CHECK (is_test_net IN (0, 1)),
                data_source TEXT NOT NULL,
                notes TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sim_telemetry_logs (
                log_id TEXT PRIMARY KEY,
                event_time TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
                resource TEXT NOT NULL,
                details TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sim_telemetry_user_time
                ON sim_telemetry_logs (username, event_time DESC);

            CREATE INDEX IF NOT EXISTS idx_sim_telemetry_ip_time
                ON sim_telemetry_logs (source_ip, event_time DESC);
            """
        )
        conn.commit()
    finally:
        conn.close()


def get_db() -> Generator[sqlite3.Connection, None, None]:
    """FastAPI dependency yielding a per-request SQLite connection."""
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def check_db_health(conn: sqlite3.Connection) -> bool:
    """Verify database responsiveness with a lightweight query."""
    cursor = conn.execute("SELECT 1;")
    row = cursor.fetchone()
    return row is not None and row[0] == 1


def _row_to_event(row: sqlite3.Row) -> SecurityEventResponse:
    """Convert a SQLite row into a SecurityEventResponse model."""
    return SecurityEventResponse(
        event_id=row["event_id"],
        event_type=row["event_type"],
        source_ip=row["source_ip"],
        username=row["username"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        description=row["description"],
        severity=SeverityLevel(row["severity"]),
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def insert_security_event(
    conn: sqlite3.Connection,
    payload: SecurityEventCreate,
) -> SecurityEventResponse:
    """Persist a validated security event and return the stored record."""
    event_id = payload.event_id or str(uuid.uuid4())
    timestamp_iso = payload.timestamp.astimezone(timezone.utc).isoformat()
    created_at_iso = datetime.now(timezone.utc).isoformat()
    source_ip_str = str(payload.source_ip)

    conn.execute(
        """
        INSERT INTO security_events (
            event_id,
            event_type,
            source_ip,
            username,
            timestamp,
            description,
            severity,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            event_id,
            payload.event_type,
            source_ip_str,
            payload.username,
            timestamp_iso,
            payload.description,
            payload.severity.value,
            created_at_iso,
        ),
    )
    conn.commit()

    cursor = conn.execute(
        """
        SELECT event_id, event_type, source_ip, username, timestamp, description, severity, created_at
        FROM security_events
        WHERE event_id = ?;
        """,
        (event_id,),
    )
    row = cursor.fetchone()
    if row is None:
        raise sqlite3.DatabaseError("Inserted security event could not be retrieved.")
    return _row_to_event(row)


def list_security_events(
    conn: sqlite3.Connection,
    severity: SeverityLevel | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[SecurityEventResponse], int]:
    """Retrieve stored security events ordered by event timestamp descending."""
    where_clause = ""
    params: list[object] = []

    if severity is not None:
        where_clause = "WHERE severity = ?"
        params.append(severity.value)

    count_cursor = conn.execute(
        f"SELECT COUNT(*) AS total FROM security_events {where_clause};",
        params,
    )
    total = int(count_cursor.fetchone()["total"])

    query_params = [*params, limit, offset]
    rows = conn.execute(
        f"""
        SELECT event_id, event_type, source_ip, username, timestamp, description, severity, created_at
        FROM security_events
        {where_clause}
        ORDER BY timestamp DESC, id DESC
        LIMIT ? OFFSET ?;
        """,
        query_params,
    ).fetchall()

    return [_row_to_event(row) for row in rows], total


def get_security_event_by_id(
    conn: sqlite3.Connection,
    event_id: str,
) -> SecurityEventResponse | None:
    """Retrieve a single security event by event_id."""
    row = conn.execute(
        """
        SELECT event_id, event_type, source_ip, username, timestamp, description, severity, created_at
        FROM security_events
        WHERE event_id = ?;
        """,
        (event_id,),
    ).fetchone()
    if row is None:
        return None
    return _row_to_event(row)


def _row_to_evidence(row: sqlite3.Row) -> EvidenceItemResponse:
    """Convert a SQLite evidence_items row to an EvidenceItemResponse."""
    return EvidenceItemResponse(
        evidence_id=row["evidence_id"],
        investigation_id=row["investigation_id"],
        event_id=row["event_id"],
        source_tool=row["source_tool"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        structured_finding=json.loads(row["structured_finding_json"]),
        classification=EvidenceClassification(row["classification"]),
        deduplication_key=row["deduplication_key"],
    )


def record_evidence_item(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    event_id: str,
    source_tool: str,
    structured_finding: dict[str, object],
    classification: EvidenceClassification,
    deduplication_key: str,
) -> tuple[EvidenceItemResponse, bool]:
    """Persist a deduplicated evidence item; returns (item, created_new)."""
    existing = conn.execute(
        """
        SELECT evidence_id, investigation_id, event_id, source_tool, timestamp,
               structured_finding_json, classification, deduplication_key
        FROM evidence_items
        WHERE investigation_id = ? AND deduplication_key = ?;
        """,
        (investigation_id, deduplication_key),
    ).fetchone()
    if existing is not None:
        return _row_to_evidence(existing), False

    evidence_id = f"evd-{uuid.uuid4().hex[:12]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO evidence_items (
            evidence_id, investigation_id, event_id, source_tool, timestamp,
            structured_finding_json, classification, deduplication_key
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            evidence_id,
            investigation_id,
            event_id,
            source_tool,
            now_iso,
            json.dumps(structured_finding, sort_keys=True),
            classification.value,
            deduplication_key,
        ),
    )
    conn.commit()
    row = conn.execute(
        """
        SELECT evidence_id, investigation_id, event_id, source_tool, timestamp,
               structured_finding_json, classification, deduplication_key
        FROM evidence_items
        WHERE evidence_id = ?;
        """,
        (evidence_id,),
    ).fetchone()
    assert row is not None
    return _row_to_evidence(row), True


def list_evidence_items(
    conn: sqlite3.Connection,
    investigation_id: str,
) -> list[EvidenceItemResponse]:
    """List all unique evidence items recorded for an investigation."""
    rows = conn.execute(
        """
        SELECT evidence_id, investigation_id, event_id, source_tool, timestamp,
               structured_finding_json, classification, deduplication_key
        FROM evidence_items
        WHERE investigation_id = ?
        ORDER BY rowid ASC;
        """,
        (investigation_id,),
    ).fetchall()
    return [_row_to_evidence(row) for row in rows]


def create_investigation_record(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    event_id: str,
    reasoner_mode: str,
) -> None:
    """Insert a new investigation in running status."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO investigations (
            investigation_id, event_id, status, reasoner_mode, started_at
        )
        VALUES (?, ?, 'running', ?, ?);
        """,
        (investigation_id, event_id, reasoner_mode, now_iso),
    )
    conn.commit()


def update_investigation_record(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    status: InvestigationStatus,
    iteration_count: int,
    tool_call_count: int,
    threat_score: int | None = None,
    verdict: InvestigationVerdict | None = None,
    confidence: float | None = None,
    error_message: str | None = None,
    completed: bool = False,
) -> None:
    """Update investigation progress or final outcome."""
    completed_at = datetime.now(timezone.utc).isoformat() if completed else None
    conn.execute(
        """
        UPDATE investigations
        SET status = ?,
            threat_score = ?,
            verdict = ?,
            confidence = ?,
            iteration_count = ?,
            tool_call_count = ?,
            error_message = ?,
            completed_at = COALESCE(?, completed_at)
        WHERE investigation_id = ?;
        """,
        (
            status.value,
            threat_score,
            verdict.value if verdict else None,
            confidence,
            iteration_count,
            tool_call_count,
            error_message,
            completed_at,
            investigation_id,
        ),
    )
    conn.commit()


def append_investigation_step(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    step_type: StepType,
    decision_summary: str,
    tool_name: str | None = None,
    tool_input: dict[str, object] | None = None,
    tool_observation: dict[str, object] | None = None,
    evidence_refs: list[str] | None = None,
    policy_decision: str | None = None,
    approval_decision: str | None = None,
    verification_result: dict[str, object] | None = None,
    duration_ms: int = 0,
) -> InvestigationStepResponse:
    """Append an immutable audit step (no private chain-of-thought)."""
    next_num_row = conn.execute(
        "SELECT COALESCE(MAX(step_number), 0) + 1 AS next_num FROM investigation_steps WHERE investigation_id = ?;",
        (investigation_id,),
    ).fetchone()
    step_number = int(next_num_row["next_num"])
    now_iso = datetime.now(timezone.utc).isoformat()
    refs = evidence_refs or []

    conn.execute(
        """
        INSERT INTO investigation_steps (
            investigation_id, step_number, step_type, decision_summary, tool_name,
            tool_input_json, tool_observation_json, evidence_refs_json,
            policy_decision, approval_decision, verification_result_json,
            duration_ms, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            investigation_id,
            step_number,
            step_type.value,
            decision_summary,
            tool_name,
            json.dumps(tool_input, sort_keys=True) if tool_input is not None else None,
            json.dumps(tool_observation, sort_keys=True) if tool_observation is not None else None,
            json.dumps(refs),
            policy_decision,
            approval_decision,
            json.dumps(verification_result, sort_keys=True) if verification_result is not None else None,
            duration_ms,
            now_iso,
        ),
    )
    conn.commit()
    return InvestigationStepResponse(
        step_number=step_number,
        step_type=step_type,
        decision_summary=decision_summary,
        tool_name=tool_name,
        tool_input=tool_input,
        tool_observation=tool_observation,
        evidence_refs=refs,
        policy_decision=policy_decision,
        approval_decision=approval_decision,
        verification_result=verification_result,
        duration_ms=duration_ms,
        created_at=datetime.fromisoformat(now_iso),
    )


def _row_to_action(row: sqlite3.Row) -> ActionRequestResponse:
    return ActionRequestResponse(
        action_id=row["action_id"],
        investigation_id=row["investigation_id"],
        tool_name=row["tool_name"],
        target_entity=row["target_entity"],
        arguments=json.loads(row["arguments_json"]),
        policy_decision=PolicyDecision(row["policy_decision"]),
        policy_reason=row["policy_reason"],
        status=ActionStatus(row["status"]),
        reviewer=row["reviewer"],
        decision_reason=row["decision_reason"],
        verification=json.loads(row["verification_json"]) if row["verification_json"] else None,
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def create_action_request(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    tool_name: str,
    target_entity: str,
    arguments: dict[str, object],
    policy_decision: PolicyDecision,
    policy_reason: str,
    status: ActionStatus,
) -> ActionRequestResponse:
    """Persist a simulated action request and policy decision."""
    action_id = f"act-{uuid.uuid4().hex[:12]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO action_requests (
            action_id, investigation_id, tool_name, target_entity, arguments_json,
            policy_decision, policy_reason, status, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            action_id,
            investigation_id,
            tool_name,
            target_entity,
            json.dumps(arguments, sort_keys=True),
            policy_decision.value,
            policy_reason,
            status.value,
            now_iso,
            now_iso,
        ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT * FROM action_requests WHERE action_id = ?;",
        (action_id,),
    ).fetchone()
    assert row is not None
    return _row_to_action(row)


def update_action_request(
    conn: sqlite3.Connection,
    *,
    action_id: str,
    status: ActionStatus,
    reviewer: str | None = None,
    decision_reason: str | None = None,
    verification: dict[str, object] | None = None,
    policy_decision: PolicyDecision | None = None,
    policy_reason: str | None = None,
) -> ActionRequestResponse:
    """Update an action request's approval, execution, or verification state."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE action_requests
        SET status = ?,
            reviewer = COALESCE(?, reviewer),
            decision_reason = COALESCE(?, decision_reason),
            verification_json = COALESCE(?, verification_json),
            policy_decision = COALESCE(?, policy_decision),
            policy_reason = COALESCE(?, policy_reason),
            updated_at = ?
        WHERE action_id = ?;
        """,
        (
            status.value,
            reviewer,
            decision_reason,
            json.dumps(verification, sort_keys=True) if verification is not None else None,
            policy_decision.value if policy_decision is not None else None,
            policy_reason,
            now_iso,
            action_id,
        ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT * FROM action_requests WHERE action_id = ?;",
        (action_id,),
    ).fetchone()
    assert row is not None
    return _row_to_action(row)


def get_action_request(
    conn: sqlite3.Connection,
    investigation_id: str,
    action_id: str,
) -> ActionRequestResponse | None:
    """Fetch a single action request scoped to an investigation."""
    row = conn.execute(
        "SELECT * FROM action_requests WHERE investigation_id = ? AND action_id = ?;",
        (investigation_id, action_id),
    ).fetchone()
    if row is None:
        return None
    return _row_to_action(row)


def list_action_requests(
    conn: sqlite3.Connection,
    investigation_id: str,
) -> list[ActionRequestResponse]:
    """List all action requests recorded for an investigation."""
    rows = conn.execute(
        "SELECT * FROM action_requests WHERE investigation_id = ? ORDER BY rowid ASC;",
        (investigation_id,),
    ).fetchall()
    return [_row_to_action(row) for row in rows]


def list_investigation_steps(
    conn: sqlite3.Connection,
    investigation_id: str,
) -> list[InvestigationStepResponse]:
    """List ordered audit steps for an investigation."""
    rows = conn.execute(
        """
        SELECT * FROM investigation_steps
        WHERE investigation_id = ?
        ORDER BY step_number ASC;
        """,
        (investigation_id,),
    ).fetchall()
    return [
        InvestigationStepResponse(
            step_number=int(row["step_number"]),
            step_type=StepType(row["step_type"]),
            decision_summary=row["decision_summary"],
            tool_name=row["tool_name"],
            tool_input=json.loads(row["tool_input_json"]) if row["tool_input_json"] else None,
            tool_observation=(
                json.loads(row["tool_observation_json"]) if row["tool_observation_json"] else None
            ),
            evidence_refs=json.loads(row["evidence_refs_json"]),
            policy_decision=row["policy_decision"],
            approval_decision=row["approval_decision"],
            verification_result=(
                json.loads(row["verification_result_json"])
                if row["verification_result_json"]
                else None
            ),
            duration_ms=int(row["duration_ms"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )
        for row in rows
    ]


def save_incident_report(
    conn: sqlite3.Connection,
    report: IncidentReportResponse,
) -> None:
    """Insert or replace the auditable incident report for an investigation."""
    conn.execute(
        """
        INSERT OR REPLACE INTO incident_reports (
            report_id, investigation_id, event_id, threat_score, verdict, confidence,
            score_breakdown_json, uncertainty_notes_json, observed_facts_json,
            ai_interpretation_json, markdown_report, generated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            report.report_id,
            report.investigation_id,
            report.event_id,
            report.threat_score,
            report.verdict.value,
            report.confidence,
            report.score_breakdown_json if hasattr(report, "score_breakdown_json") else report.observed_facts.score_breakdown.model_dump_json(),
            json.dumps(report.uncertainty_notes),
            report.observed_facts.model_dump_json(),
            report.ai_interpretation.model_dump_json(),
            report.markdown_report,
            report.generated_at.isoformat(),
        ),
    )
    conn.commit()


def get_incident_report(
    conn: sqlite3.Connection,
    investigation_id: str,
) -> IncidentReportResponse | None:
    """Fetch the incident report for an investigation if generated."""
    row = conn.execute(
        "SELECT * FROM incident_reports WHERE investigation_id = ?;",
        (investigation_id,),
    ).fetchone()
    if row is None:
        return None
    return IncidentReportResponse(
        report_id=row["report_id"],
        investigation_id=row["investigation_id"],
        event_id=row["event_id"],
        threat_score=int(row["threat_score"]),
        verdict=InvestigationVerdict(row["verdict"]),
        confidence=float(row["confidence"]),
        uncertainty_notes=json.loads(row["uncertainty_notes_json"]),
        observed_facts=ObservedFactsSection.model_validate_json(row["observed_facts_json"]),
        ai_interpretation=AIInterpretationSection.model_validate_json(row["ai_interpretation_json"]),
        markdown_report=row["markdown_report"],
        generated_at=datetime.fromisoformat(row["generated_at"]),
    )


def get_investigation_detail(
    conn: sqlite3.Connection,
    investigation_id: str,
) -> InvestigationResponse | None:
    """Assemble full investigation detail including evidence, trace, actions, and report."""
    row = conn.execute(
        "SELECT * FROM investigations WHERE investigation_id = ?;",
        (investigation_id,),
    ).fetchone()
    if row is None:
        return None
    return InvestigationResponse(
        investigation_id=row["investigation_id"],
        event_id=row["event_id"],
        status=InvestigationStatus(row["status"]),
        reasoner_mode=row["reasoner_mode"],
        threat_score=row["threat_score"],
        verdict=InvestigationVerdict(row["verdict"]) if row["verdict"] else None,
        confidence=row["confidence"],
        iteration_count=int(row["iteration_count"]),
        tool_call_count=int(row["tool_call_count"]),
        error_message=row["error_message"],
        started_at=datetime.fromisoformat(row["started_at"]),
        completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
        evidence_items=list_evidence_items(conn, investigation_id),
        steps=list_investigation_steps(conn, investigation_id),
        actions=list_action_requests(conn, investigation_id),
        report=get_incident_report(conn, investigation_id),
    )


def list_investigations(
    conn: sqlite3.Connection,
    *,
    status_filter: InvestigationStatus | None = None,
    verdict_filter: InvestigationVerdict | None = None,
    has_pending_approval: bool | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[InvestigationResponse], int]:
    """List investigations ordered most-recent first."""
    clauses: list[str] = []
    params: list[object] = []
    if status_filter is not None:
        clauses.append("status = ?")
        params.append(status_filter.value)
    if verdict_filter is not None:
        clauses.append("verdict = ?")
        params.append(verdict_filter.value)
    if has_pending_approval is True:
        clauses.append(
            """
            EXISTS (
                SELECT 1
                FROM action_requests ar
                WHERE ar.investigation_id = investigations.investigation_id
                  AND ar.status = 'pending_approval'
            )
            """.strip()
        )
    elif has_pending_approval is False:
        clauses.append(
            """
            NOT EXISTS (
                SELECT 1
                FROM action_requests ar
                WHERE ar.investigation_id = investigations.investigation_id
                  AND ar.status = 'pending_approval'
            )
            """.strip()
        )

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total = int(
        conn.execute(
            f"SELECT COUNT(*) AS total FROM investigations {where_sql};",
            params,
        ).fetchone()["total"]
    )

    rows = conn.execute(
        f"""
        SELECT investigation_id FROM investigations
        {where_sql}
        ORDER BY started_at DESC, rowid DESC
        LIMIT ? OFFSET ?;
        """,
        [*params, limit, offset],
    ).fetchall()
    items = []
    for r in rows:
        detail = get_investigation_detail(conn, str(r["investigation_id"]))
        if detail is not None:
            items.append(detail)
    return items, total
