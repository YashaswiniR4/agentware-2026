"""Tests for health check, event ingestion, event retrieval, and validation."""

import sqlite3
import uuid
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture()
def test_db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Provide an isolated temporary SQLite database path per test."""
    db_file = tmp_path / "test_security_events.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_file))
    return db_file


@pytest.fixture()
def client(test_db_path: Path) -> Generator[TestClient, None, None]:
    """Yield a FastAPI TestClient running lifespan startup against the temp DB."""
    with TestClient(app) as test_client:
        yield test_client


def _sample_event(**overrides: object) -> dict[str, object]:
    """Build a valid security event payload with optional field overrides."""
    payload: dict[str, object] = {
        "event_type": "brute_force_login",
        "source_ip": "192.0.2.45",
        "username": "jdoe",
        "timestamp": "2026-11-28T08:30:00Z",
        "description": "Multiple failed SSH login attempts detected within 60 seconds.",
        "severity": "high",
    }
    payload.update(overrides)
    return payload


def _count_rows(db_path: Path) -> int:
    """Count rows directly in SQLite to verify invalid input never persists."""
    conn = sqlite3.connect(db_path)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM security_events;").fetchone()[0])
    finally:
        conn.close()


def test_health_endpoint(client: TestClient) -> None:
    """GET /health returns 200 and reports healthy API and SQLite status."""
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert body["service"] == "Autonomous AI Cybersecurity Investigator"


def test_create_event_generates_event_id_when_omitted(
    client: TestClient,
    test_db_path: Path,
) -> None:
    """POST /api/events generates a UUID event_id when omitted and persists the row."""
    payload = _sample_event()

    response = client.post("/api/events", json=payload)

    assert response.status_code == 201
    body = response.json()
    # Validate generated event_id is a valid UUID
    parsed_uuid = uuid.UUID(body["event_id"])
    assert str(parsed_uuid) == body["event_id"]
    assert body["event_type"] == payload["event_type"]
    assert body["source_ip"] == "192.0.2.45"
    assert body["username"] == "jdoe"
    assert body["timestamp"] == "2026-11-28T08:30:00Z"
    assert body["description"] == payload["description"]
    assert body["severity"] == "high"
    assert "created_at" in body
    assert _count_rows(test_db_path) == 1


def test_create_event_with_explicit_event_id_and_case_insensitive_severity(
    client: TestClient,
) -> None:
    """POST /api/events preserves explicit event_id and normalizes severity casing."""
    payload = _sample_event(
        event_id="evt-ssh-001",
        source_ip="2001:db8::1",
        severity="CRITICAL",
    )

    response = client.post("/api/events", json=payload)

    assert response.status_code == 201
    body = response.json()
    assert body["event_id"] == "evt-ssh-001"
    assert body["source_ip"] == "2001:db8::1"
    assert body["severity"] == "critical"


def test_create_duplicate_event_id_returns_conflict(
    client: TestClient,
    test_db_path: Path,
) -> None:
    """POST /api/events rejects duplicate event_id with 409 Conflict."""
    payload = _sample_event(event_id="evt-dup-1")
    first = client.post("/api/events", json=payload)
    assert first.status_code == 201

    second = client.post("/api/events", json=payload)
    assert second.status_code == 409
    assert "already exists" in second.json()["detail"]
    assert _count_rows(test_db_path) == 1


def test_get_events_empty_and_ordered_retrieval(client: TestClient) -> None:
    """GET /api/events returns stored events newest-first with filtering and pagination."""
    empty_resp = client.get("/api/events")
    assert empty_resp.status_code == 200
    assert empty_resp.json() == {"events": [], "total": 0, "limit": 100, "offset": 0}

    older = _sample_event(
        event_id="evt-1",
        timestamp="2026-11-28T08:00:00Z",
        severity="low",
    )
    newer = _sample_event(
        event_id="evt-2",
        timestamp="2026-11-28T09:00:00Z",
        severity="high",
    )
    newest = _sample_event(
        event_id="evt-3",
        timestamp="2026-11-28T10:00:00Z",
        severity="high",
    )

    for event in (older, newer, newest):
        res = client.post("/api/events", json=event)
        assert res.status_code == 201

    all_resp = client.get("/api/events")
    assert all_resp.status_code == 200
    all_body = all_resp.json()
    assert all_body["total"] == 3
    assert [item["event_id"] for item in all_body["events"]] == ["evt-3", "evt-2", "evt-1"]

    high_resp = client.get("/api/events", params={"severity": "high", "limit": 1, "offset": 1})
    assert high_resp.status_code == 200
    high_body = high_resp.json()
    assert high_body["total"] == 2
    assert high_body["limit"] == 1
    assert high_body["offset"] == 1
    assert [item["event_id"] for item in high_body["events"]] == ["evt-2"]


@pytest.mark.parametrize(
    "invalid_payload",
    [
        _sample_event(source_ip="999.999.999.999"),
        _sample_event(source_ip="not-an-ip"),
        _sample_event(severity="catastrophic"),
        _sample_event(severity=""),
        _sample_event(timestamp="not-a-timestamp"),
        _sample_event(username="   "),
        _sample_event(event_type=""),
        _sample_event(description="   "),
        _sample_event(event_id="bad id with spaces"),
        _sample_event(unexpected_field="should-fail"),
        {
            "event_type": "brute_force_login",
            "source_ip": "192.0.2.10",
        },
    ],
)
def test_invalid_event_input_rejected_and_not_stored(
    client: TestClient,
    test_db_path: Path,
    invalid_payload: dict[str, object],
) -> None:
    """POST /api/events rejects invalid payloads with 422 and writes nothing to SQLite."""
    response = client.post("/api/events", json=invalid_payload)

    assert response.status_code == 422
    assert _count_rows(test_db_path) == 0


def test_invalid_query_parameters_rejected(client: TestClient) -> None:
    """GET /api/events validates severity, limit, and offset query parameters."""
    bad_severity = client.get("/api/events", params={"severity": "unknown"})
    assert bad_severity.status_code == 422

    bad_limit = client.get("/api/events", params={"limit": 0})
    assert bad_limit.status_code == 422
