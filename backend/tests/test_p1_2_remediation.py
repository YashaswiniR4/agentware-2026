"""P1.2 regression tests covering multi-word auth headers, dict-key sanitization, short secrets,
action-ledger target sanitization, exception redaction, and default HTTPTransport egress guards.
"""

from __future__ import annotations

import json
import logging
import ssl
from pathlib import Path

import httpx
import pytest
from starlette.requests import Request

from app.agent.llm_client import (
    DEFAULT_GEMINI_BASE_URL,
    GeminiEgressBlockedError,
    GeminiReasoner,
    LLMExecutionError,
    clamp_http_client_loggers,
    redact_secrets_in_text,
    sanitize_structured_value,
)
from app.agent.orchestrator import run_synchronous_investigation
from app.agent.reporting import build_incident_report
from app.agent.scoring import compute_deterministic_score
from app.database import (
    get_connection,
    init_db,
    insert_security_event,
    list_action_requests,
)
from app.main import unhandled_exception_handler
from app.models import InvestigationStatus, InvestigationVerdict, SecurityEventCreate
from app.sim_seed import seed_simulated_environment


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "p1_2_backend.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_file))
    init_db(db_file)
    conn = get_connection(db_file)
    try:
        seed_simulated_environment(conn, force_reset=True)
    finally:
        conn.close()
    return db_file


@pytest.mark.parametrize(
    ("raw_header", "leaked_payload"),
    [
        ("Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw=="),
        ("Proxy-Authorization: Basic cHJveHlVc2VyOnByb3h5UGFzcw==", "cHJveHlVc2VyOnByb3h5UGFzcw=="),
        ("Authorization: Token custom_opaque_token_778899", "custom_opaque_token_778899"),
        (
            'Authorization: Digest username="alice", realm="soc", nonce="abc", response="deadbeef9988"',
            "deadbeef9988",
        ),
        (
            "Proxy-Authorization: AWS4-HMAC-SHA256 Credential=AKIA123456/20261130/us-east-1/execute-api/aws4_request",
            "AKIA123456",
        ),
        ("Authorization: Bearer opaque-bearer-value-5566", "opaque-bearer-value-5566"),
        ('"Authorization": "Basic anNvbkJhc2ljU2VjcmV0"', "anNvbkJhc2ljU2VjcmV0"),
        ("'Proxy-Authorization': 'Basic cHl0aG9uRGljdFNlY3JldA=='", "cHl0aG9uRGljdFNlY3JldA=="),
    ],
)
def test_multiword_auth_headers_fully_redacted(
    raw_header: str,
    leaked_payload: str,
) -> None:
    """Requirement 6: Basic, Proxy-Authorization, Token, Digest, and Bearer payloads are completely scrubbed."""
    redacted = redact_secrets_in_text(raw_header)
    assert leaked_payload not in redacted
    assert "[REDACTED]" in redacted


def test_sensitive_dict_keys_redact_arbitrary_opaque_values_while_sparing_safe_fields() -> None:
    """Requirement 6: Context-aware recursive sanitization scrubs arbitrary values under sensitive keys."""
    payload = {
        "action_id": "act-001122334455",
        "source_ip": "203.0.113.54",
        "username": "alice",
        "timestamp": "2026-11-30T10:00:00+00:00",
        "verification": {"verified_ip": "203.0.113.54", "ip_blocked": True},
        "headers": {
            "Authorization": "opaque-unpatterned-value-001",
            "Proxy-Authorization": "Basic arbitrary-b64",
            "x-goog-api-key": "custom-gemini-key-without-prefix",
            "x-operator-key": "custom-op-key",
            "Content-Type": "application/json",
        },
        "api_key": "short-key",
        "auth_token": ["list-secret-1", "list-secret-2"],
        "nested": {"signing_key": "opaque-signing-val", "max_tokens": 512},
    }

    sanitized = sanitize_structured_value(payload)
    serialized = json.dumps(sanitized)

    for secret in (
        "opaque-unpatterned-value-001",
        "arbitrary-b64",
        "custom-gemini-key-without-prefix",
        "custom-op-key",
        "short-key",
        "list-secret-1",
        "list-secret-2",
        "opaque-signing-val",
    ):
        assert secret not in serialized

    assert sanitized["action_id"] == "act-001122334455"  # type: ignore[index]
    assert sanitized["source_ip"] == "203.0.113.54"  # type: ignore[index]
    assert sanitized["username"] == "alice"  # type: ignore[index]
    assert sanitized["verification"] == {"verified_ip": "203.0.113.54", "ip_blocked": True}  # type: ignore[index]
    assert sanitized["headers"]["Content-Type"] == "application/json"  # type: ignore[index]
    assert sanitized["nested"]["max_tokens"] == 512  # type: ignore[index]


def test_short_configured_keys_do_not_corrupt_ordinary_identifiers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 6: Short env keys (<6 chars) never corrupt action_id, usernames, or status fields, yet still scrub headers/dict keys."""
    monkeypatch.setenv("LLM_API_KEY", "id")
    monkeypatch.setenv("OPERATOR_API_KEY", "act")

    sample = {
        "action_id": "act-998877",
        "event_id": "evt-valid-001",
        "username": "sidney",
        "status": "completed",
        "headers": {
            "x-goog-api-key": "id",
            "x-operator-key": "act",
        },
    }
    sanitized = sanitize_structured_value(sample)
    assert sanitized["action_id"] == "act-998877"  # type: ignore[index]
    assert sanitized["event_id"] == "evt-valid-001"  # type: ignore[index]
    assert sanitized["username"] == "sidney"  # type: ignore[index]
    assert sanitized["status"] == "completed"  # type: ignore[index]
    assert sanitized["headers"]["x-goog-api-key"] == "[REDACTED]"  # type: ignore[index]
    assert sanitized["headers"]["x-operator-key"] == "[REDACTED]"  # type: ignore[index]

    line = redact_secrets_in_text("action_id=act-998877 status=completed x-goog-api-key: id")
    assert "act-998877" in line
    assert "status=completed" in line
    assert line.endswith("x-goog-api-key: [REDACTED]")


def test_denied_action_with_secret_like_target_entity_redacted_in_ledger_and_report(
    isolated_db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 2 & 6: Secret-like invalid username on denied action is redacted in DB, steps, and report while checked raw in memory."""
    monkeypatch.setenv("LLM_API_KEY", "secret-gemini-env-12345")
    secret_username = "AIzaSyDeniedTargetUserKey1234567890"
    basic_reason = "Authorization: Basic dXNlcm5hbWU6cGFzc3dvcmQ="

    conn = get_connection(isolated_db)
    try:
        ev = insert_security_event(
            conn,
            SecurityEventCreate(
                event_id="evt-denied-secret-target",
                event_type="phishing_bec_alert",
                source_ip="203.0.113.53",
                username="carol",
                timestamp="2026-11-30T10:10:00Z",
                description="Test secret-like target entity on denied action.",
                severity="high",
            ),
        )
        turns = [
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "functionCall": {
                                        "name": "suspend_user_account",
                                        "args": {
                                            "username": secret_username,
                                            "reason": basic_reason,
                                        },
                                    }
                                }
                            ]
                        }
                    }
                ]
            },
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "decision_summary": "Denied invalid user suspension request.",
                                            "executive_summary": "Action denied safely by policy.",
                                            "threat_assessment": "Unknown user request denied without execution.",
                                            "recommendations": ["Review alert triage logs."],
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        ]
        state = {"i": 0}

        def _handler(_req: httpx.Request) -> httpx.Response:
            idx = min(state["i"], len(turns) - 1)
            state["i"] += 1
            return httpx.Response(200, json=turns[idx])

        reasoner = GeminiReasoner(
            api_key="secret-gemini-env-12345",
            transport=httpx.MockTransport(_handler),
        )
        inv = run_synchronous_investigation(conn, event_id=ev.event_id, reasoner=reasoner)

        assert inv.status == InvestigationStatus.COMPLETED
        actions = list_action_requests(conn, inv.investigation_id)
        assert len(actions) == 1
        assert actions[0].status.value == "denied"
        assert "does not exist" in actions[0].policy_reason

        full_inv_blob = json.dumps(inv.model_dump(mode="json"))
        raw_db_actions = json.dumps([a.model_dump(mode="json") for a in actions])
        for leaked in (secret_username, "dXNlcm5hbWU6cGFzc3dvcmQ=", "secret-gemini-env-12345"):
            assert leaked not in full_inv_blob
            assert leaked not in raw_db_actions

        # Verify in-memory report rebuild helper also scrubs _format_action_line / incomplete_reason
        breakdown, conf, notes = compute_deterministic_score(ev, [])
        rep = build_incident_report(
            investigation_id=inv.investigation_id,
            event=ev,
            evidence_items=[],
            score_breakdown=breakdown,
            verdict=InvestigationVerdict.SUSPICIOUS_MONITOR,
            confidence=conf,
            uncertainty_notes=notes,
            actions=actions,
            reasoner_mode="gemini",
            final_assessment=inv.report.ai_interpretation,  # type: ignore[arg-type]
            incomplete_reason="Failed with Authorization: Basic dXNlcjpwYXNz",
        )
        assert "dXNlcjpwYXNz" not in rep.markdown_report
    finally:
        conn.close()


@pytest.mark.anyio
async def test_unhandled_exception_handler_redacts_secrets_and_proxy_creds_from_logs(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 2 & 6: Unhandled FastAPI exception handler redacts message and traceback before logging."""
    monkeypatch.setenv("LLM_API_KEY", "unhandled-gemini-key-888")
    clamp_http_client_loggers()

    async def _receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/test-unhandled",
        "headers": [],
    }
    request = Request(scope, _receive)  # type: ignore[arg-type]

    try:
        raise RuntimeError(
            "Crash with Authorization: Basic c2VjcmV0OnBhc3M= "
            "Proxy-Authorization: Basic cHJveHl1OnByb3h5cA== "
            "key=unhandled-gemini-key-888"
        )
    except RuntimeError as exc:
        with caplog.at_level(logging.ERROR):
            resp = await unhandled_exception_handler(request, exc)

    assert resp.status_code == 500
    assert json.loads(resp.body) == {"detail": "An unexpected internal server error occurred."}
    for leaked in ("c2VjcmV0OnBhc3M=", "cHJveHl1OnByb3h5cA==", "unhandled-gemini-key-888"):
        assert leaked not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_default_real_httptransport_retains_tls_and_no_proxy_and_blocks_tampered_url(
    isolated_db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requirement 4 & 6: When transport=None and real httpx.Client is used, real HTTPTransport enforces TLS & trust_env=False and GuadedGeminiTransport still blocks bad URLs."""
    monkeypatch.setenv("HTTP_PROXY", "http://proxyuser:proxysecret@127.0.0.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxyuser:proxysecret@127.0.0.1:9999")

    init_records: list[dict[str, object]] = []
    request_urls: list[str] = []
    real_init = httpx.HTTPTransport.__init__

    def _spy_init(self: httpx.HTTPTransport, *args: object, **kwargs: object) -> None:
        init_records.append(dict(kwargs))
        real_init(self, *args, **kwargs)  # type: ignore[arg-type]

    def _mock_handle(self: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
        request_urls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "decision_summary": "Done.",
                                            "executive_summary": "Summary.",
                                            "threat_assessment": "Threat assessed.",
                                            "recommendations": ["Monitor."],
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr(httpx.HTTPTransport, "__init__", _spy_init)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _mock_handle)

    conn = get_connection(isolated_db)
    try:
        ev = insert_security_event(
            conn,
            SecurityEventCreate(
                event_id="evt-default-transport-guard",
                event_type="transport_check",
                source_ip="198.51.100.10",
                username="alice",
                timestamp="2026-11-30T10:20:00Z",
                description="Verify default HTTPTransport path.",
                severity="low",
            ),
        )

        # 1. Tampered base_url after construction must be blocked before handle_request
        observer_events: list[dict[str, object]] = []
        tampered = GeminiReasoner(
            api_key="test-default-transport-key",
            base_url=DEFAULT_GEMINI_BASE_URL,
            egress_observer=observer_events.append,
        )
        tampered.base_url = "https://evil.example/v1beta"
        with pytest.raises(LLMExecutionError, match="egress guard blocked"):
            tampered.next_turn(event=ev, tool_declarations=[], history=[])
        assert request_urls == []
        assert observer_events[-1]["allowed"] is False

        # 2. Valid Gemini request runs through GuardedGeminiTransport -> HTTPTransport(verify=SSLContext, trust_env=False)
        observer_events.clear()
        good = GeminiReasoner(
            api_key="test-default-transport-key",
            base_url=DEFAULT_GEMINI_BASE_URL,
            egress_observer=observer_events.append,
        )
        out = good.next_turn(event=ev, tool_declarations=[], history=[])
        assert out.final_assessment is not None
    finally:
        conn.close()

    assert len(init_records) == 2
    for rec in init_records:
        assert isinstance(rec.get("verify"), ssl.SSLContext)
        assert rec.get("trust_env") is False
    assert request_urls == [
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    ]
    assert observer_events[0]["allowed"] is True
    assert observer_events[0]["response_received"] is True
