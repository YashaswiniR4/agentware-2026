"""Unit tests for Phase 2 database seeding, tools, correlation, scoring, and policy."""

from pathlib import Path

import pytest

from app.database import get_connection, init_db
from app.sim_seed import (
    SCENARIO_EVENTS,
    seed_scenario_security_events,
    seed_simulated_environment,
)


@pytest.fixture()
def phase2_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create and initialize a temporary SQLite database for Phase 2 unit tests."""
    db_file = tmp_path / "phase2_unit.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_file))
    init_db(db_file)
    conn = get_connection(db_file)
    try:
        seed_simulated_environment(conn)
    finally:
        conn.close()
    return db_file


def test_stage1_seeded_scenarios_and_test_net_isolation(phase2_db: Path) -> None:
    """Verify 4 reproducible scenarios seed cleanly and TEST-NET IPs are marked simulated."""
    conn = get_connection(phase2_db)
    try:
        # security_events remains empty by default so Phase 1 behavior is preserved
        event_count = conn.execute("SELECT COUNT(*) FROM security_events;").fetchone()[0]
        assert event_count == 0

        # Idempotent second seed does not duplicate rows
        seed_simulated_environment(conn)
        users_count = conn.execute("SELECT COUNT(*) FROM sim_users;").fetchone()[0]
        assert users_count == 6

        # All TEST-NET IPs must explicitly be flagged as simulated test data
        intel_rows = conn.execute("SELECT * FROM sim_threat_intel_ips;").fetchall()
        assert len(intel_rows) == 4
        for row in intel_rows:
            assert row["is_test_net"] == 1
            assert row["data_source"] == "simulated_test_net_seed"
            assert "NOT real public IP reputation" in row["notes"]

        # Scenario events seed cleanly
        inserted_ids = seed_scenario_security_events(conn)
        assert len(inserted_ids) == len(SCENARIO_EVENTS) == 4
        assert conn.execute("SELECT COUNT(*) FROM security_events;").fetchone()[0] == 4
    finally:
        conn.close()


def test_stage2_tool_registry_dedup_and_deterministic_scoring(phase2_db: Path) -> None:
    """Verify tool execution, evidence deduplication, and deterministic scoring on all 4 scenarios."""
    from app.agent.scoring import compute_deterministic_score
    from app.agent.tools.intel_tools import register_intel_tools
    from app.agent.tools.registry import ToolExecutionContext, ToolRegistry
    from app.database import (
        get_security_event_by_id,
        list_evidence_items,
        record_evidence_item,
    )

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        registry = ToolRegistry()
        register_intel_tools(registry)

        declarations = registry.list_gemini_declarations()
        assert {d["name"] for d in declarations} == {
            "query_event_history",
            "lookup_ip_reputation",
            "get_user_profile_and_sessions",
            "inspect_auth_and_host_logs",
        }

        # Invalid arguments rejected safely
        validated, err = registry.validate_args("lookup_ip_reputation", {"ip_address": "not-an-ip"})
        assert validated is None
        assert err is not None

        expected_scores = {
            "evt-scenario-benign-001": 0,
            "evt-scenario-burst-002": 85,
            "evt-scenario-spray-003": 100,
            "evt-scenario-priv-004": 100,
        }

        for idx, (event_id, expected_score) in enumerate(expected_scores.items(), start=1):
            event = get_security_event_by_id(conn, event_id)
            assert event is not None
            inv_id = f"inv-stage2-{idx}"
            conn.execute(
                """
                INSERT INTO investigations (investigation_id, event_id, status, reasoner_mode, started_at)
                VALUES (?, ?, 'running', 'test', '2026-11-28T10:00:00+00:00');
                """,
                (inv_id, event_id),
            )
            conn.commit()
            ctx = ToolExecutionContext(conn=conn, investigation_id=inv_id, event=event)

            # Execute intel tools twice to prove deduplication prevents score inflation
            for _ in range(2):
                for tool_name, raw_args in [
                    ("lookup_ip_reputation", {"ip_address": event.source_ip}),
                    ("get_user_profile_and_sessions", {"username": event.username}),
                    (
                        "inspect_auth_and_host_logs",
                        {"username": event.username, "source_ip": event.source_ip, "window_minutes": 60},
                    ),
                ]:
                    args, val_err = registry.validate_args(tool_name, raw_args)
                    assert val_err is None and args is not None
                    spec = registry.get(tool_name)
                    assert spec is not None
                    res = registry.execute_validated(spec, args, ctx)
                    assert res.success is True
                    for draft in res.evidence_drafts:
                        record_evidence_item(
                            conn,
                            investigation_id=inv_id,
                            event_id=event.event_id,
                            source_tool=draft.source_tool,
                            structured_finding=draft.structured_finding,
                            classification=draft.classification,
                            deduplication_key=draft.deduplication_key,
                        )

            evidence = list_evidence_items(conn, inv_id)
            assert len(evidence) == 3  # Deduplicated despite running twice
            breakdown, confidence, uncertainty = compute_deterministic_score(event, evidence)
            assert breakdown.final_score == expected_score
            assert confidence == 1.0
            assert any("RFC 5737 TEST-NET" in note for note in uncertainty)
    finally:
        conn.close()


def test_stage3_policy_engine_emergency_stop_and_operator_auth(
    phase2_db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify code-enforced safety policies, emergency stop, simulated actions, and operator auth."""
    from fastapi import HTTPException

    from app.agent.policy import (
        evaluate_simulated_action,
        get_emergency_stop_state,
        set_emergency_stop_state,
        verify_operator_key,
    )
    from app.agent.tools.intel_tools import register_intel_tools
    from app.agent.tools.registry import ToolExecutionContext, ToolRegistry
    from app.agent.tools.response_tools import (
        BlockSourceIPArgs,
        RevokeUserSessionsArgs,
        SuspendUserAccountArgs,
        VerifyContainmentStateArgs,
        register_response_tools,
    )
    from app.database import get_security_event_by_id
    from app.models import PolicyDecision

    # Operator key fail-closed verification
    monkeypatch.delenv("OPERATOR_API_KEY", raising=False)
    with pytest.raises(HTTPException) as exc_unset:
        verify_operator_key("anything")
    assert exc_unset.value.status_code == 503

    monkeypatch.setenv("OPERATOR_API_KEY", "test-op-secret-123")
    with pytest.raises(HTTPException) as exc_missing:
        verify_operator_key(None)
    assert exc_missing.value.status_code == 401

    with pytest.raises(HTTPException) as exc_wrong:
        verify_operator_key("wrong-key")
    assert exc_wrong.value.status_code == 403

    verify_operator_key("test-op-secret-123")

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        # Hard denials
        deny_loopback = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="127.0.0.1", reason="Attempt loopback block"),
            threat_score=100,
        )
        assert deny_loopback.decision == PolicyDecision.DENIED

        deny_allowlisted = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="198.51.100.10", reason="Attempt VPN block"),
            threat_score=100,
        )
        assert deny_allowlisted.decision == PolicyDecision.DENIED

        deny_protected = evaluate_simulated_action(
            conn,
            tool_name="suspend_user_account",
            validated_args=SuspendUserAccountArgs(username="system", reason="Attempt protected suspend"),
            threat_score=100,
        )
        assert deny_protected.decision == PolicyDecision.DENIED

        # Approval gating for high-impact / privileged / low-score actions
        req_suspend = evaluate_simulated_action(
            conn,
            tool_name="suspend_user_account",
            validated_args=SuspendUserAccountArgs(username="carol", reason="Compromised user"),
            threat_score=100,
        )
        assert req_suspend.decision == PolicyDecision.REQUIRES_APPROVAL

        req_admin_revoke = evaluate_simulated_action(
            conn,
            tool_name="revoke_user_sessions",
            validated_args=RevokeUserSessionsArgs(username="secadmin", reason="Admin compromise"),
            threat_score=100,
        )
        assert req_admin_revoke.decision == PolicyDecision.REQUIRES_APPROVAL

        req_low_score = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.77", reason="Low confidence"),
            threat_score=40,
        )
        assert req_low_score.decision == PolicyDecision.REQUIRES_APPROVAL

        # Permitted low-impact actions at >= 60
        permit_ip = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.77", reason="Brute force source"),
            threat_score=85,
        )
        assert permit_ip.decision == PolicyDecision.PERMITTED

        permit_sess = evaluate_simulated_action(
            conn,
            tool_name="revoke_user_sessions",
            validated_args=RevokeUserSessionsArgs(username="carol", reason="Spray compromise"),
            threat_score=90,
        )
        assert permit_sess.decision == PolicyDecision.PERMITTED

        # Emergency stop blocks even approved executions
        assert get_emergency_stop_state(conn).enabled is False
        set_emergency_stop_state(
            conn,
            enabled=True,
            updated_by="soc-lead",
            reason="Maintenance freeze",
        )
        blocked_by_stop = evaluate_simulated_action(
            conn,
            tool_name="suspend_user_account",
            validated_args=SuspendUserAccountArgs(username="carol", reason="Approved earlier"),
            threat_score=100,
            allow_approved_execution=True,
        )
        assert blocked_by_stop.decision == PolicyDecision.DENIED
        assert "Emergency stop" in blocked_by_stop.reason

        set_emergency_stop_state(
            conn,
            enabled=False,
            updated_by="soc-lead",
            reason="Freeze lifted",
        )

        # Tool registry blocks simulated actions unless explicitly permitted
        registry = ToolRegistry()
        register_intel_tools(registry)
        register_response_tools(registry)
        event = get_security_event_by_id(conn, "evt-scenario-spray-003")
        assert event is not None
        ctx = ToolExecutionContext(conn=conn, investigation_id="inv-stage3", event=event)

        spec_revoke = registry.get("revoke_user_sessions")
        assert spec_revoke is not None
        blocked_direct = registry.execute_validated(
            spec_revoke,
            RevokeUserSessionsArgs(username="carol", reason="Direct call without policy"),
            ctx,
            allow_simulated_action=False,
        )
        assert blocked_direct.success is False

        ok_revoke = registry.execute_validated(
            spec_revoke,
            RevokeUserSessionsArgs(username="carol", reason="Policy-permitted revocation"),
            ctx,
            allow_simulated_action=True,
        )
        assert ok_revoke.success is True
        assert ok_revoke.data["revoked_session_count"] == 1

        spec_verify = registry.get("verify_containment_state")
        assert spec_verify is not None
        verified = registry.execute_validated(
            spec_verify,
            VerifyContainmentStateArgs(username="carol", ip_address="198.51.100.200"),
            ctx,
        )
        assert verified.success is True
        assert verified.data["active_session_count"] == 0
        assert verified.data["revoked_session_count"] == 1
    finally:
        conn.close()


def test_stage4_gemini_reasoner_parsing_and_orchestrator_limits(
    phase2_db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Gemini function-call parsing (no thought persistence) and orchestrator bounds."""
    import httpx

    from app.agent.llm_client import (
        GeminiReasoner,
        LLMConfigurationError,
        LLMExecutionError,
        PlannedToolCall,
        ReasonerTurnOutput,
        build_reasoner_from_env,
    )
    from app.agent.orchestrator import run_synchronous_investigation
    from app.database import get_security_event_by_id
    from app.models import InvestigationStatus, SecurityEventResponse, StepType

    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    with pytest.raises(LLMConfigurationError):
        build_reasoner_from_env()

    monkeypatch.setenv("LLM_PROVIDER", "unsupported")
    monkeypatch.setenv("LLM_API_KEY", "dummy")
    with pytest.raises(LLMConfigurationError):
        build_reasoner_from_env()

    # Mock Gemini HTTP response with a thought=true part (must be ignored) + functionCall
    captured_headers: dict[str, str] = {}

    class _FakeResponse:
        status_code = 200

        def json(self) -> dict[str, object]:
            return {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"thought": True, "text": "PRIVATE_COT_MUST_NOT_BE_PERSISTED"},
                                {
                                    "functionCall": {
                                        "name": "lookup_ip_reputation",
                                        "args": {"ip_address": "203.0.113.77"},
                                    }
                                },
                            ]
                        }
                    }
                ]
            }

    class _FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> "_FakeClient":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _FakeResponse:
            captured_headers.update(headers)
            assert "key=" not in url
            return _FakeResponse()

    monkeypatch.setattr(httpx, "Client", _FakeClient)

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        event = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert event is not None

        reasoner = GeminiReasoner(api_key="test-key-xyz", timeout_seconds=5.0)
        turn = reasoner.next_turn(
            event=event,
            tool_declarations=[{"name": "lookup_ip_reputation", "parameters": {"type": "object"}}],
            history=[],
        )
        assert captured_headers["x-goog-api-key"] == "test-key-xyz"
        assert len(turn.tool_calls) == 1
        assert turn.tool_calls[0].name == "lookup_ip_reputation"
        assert "PRIVATE_COT_MUST_NOT_BE_PERSISTED" not in turn.decision_summary

        # Timeout error handling on GeminiReasoner
        class _TimeoutClient(_FakeClient):
            def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _FakeResponse:
                raise httpx.ReadTimeout("timed out")

        monkeypatch.setattr(httpx, "Client", _TimeoutClient)
        with pytest.raises(LLMExecutionError):
            reasoner.next_turn(event=event, tool_declarations=[], history=[])

        # Orchestrator max_iterations guard
        class _LoopingReasoner:
            mode_name = "fake_looping"

            def next_turn(
                self,
                *,
                event: SecurityEventResponse,
                tool_declarations: list[dict[str, object]],
                history: list[dict[str, object]],
            ) -> ReasonerTurnOutput:
                return ReasonerTurnOutput(
                    decision_summary="Looping tool call",
                    tool_calls=[
                        PlannedToolCall(
                            name="lookup_ip_reputation",
                            arguments={"ip_address": event.source_ip},
                        )
                    ],
                )

        monkeypatch.setenv("AGENT_MAX_ITERATIONS", "2")
        monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "10")
        failed_inv = run_synchronous_investigation(
            conn,
            event_id="evt-scenario-burst-002",
            reasoner=_LoopingReasoner(),
        )
        assert failed_inv.status == InvestigationStatus.FAILED
        assert failed_inv.iteration_count == 2
        assert "max iteration limit" in (failed_inv.error_message or "")
        assert any(step.step_type == StepType.ERROR for step in failed_inv.steps)
    finally:
        conn.close()


def test_gemini_multiturn_thought_signature_and_error_handling(
    phase2_db: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify _build_contents multi-turn thoughtSignature preservation and response error guards."""
    import json
    import ssl

    import httpx

    from app.agent.llm_client import (
        GeminiReasoner,
        LLMConfigurationError,
        LLMExecutionError,
    )
    from app.agent.orchestrator import run_synchronous_investigation
    from app.database import get_security_event_by_id
    from app.models import InvestigationStatus

    # SSL_CERT_FILE validation
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        event = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert event is not None

        reasoner = GeminiReasoner(api_key="secret-gemini-key-999", timeout_seconds=5.0)
        with pytest.raises(LLMConfigurationError):
            reasoner.next_turn(event=event, tool_declarations=[], history=[])

        monkeypatch.delenv("SSL_CERT_FILE", raising=False)

        # Verify _build_contents preserves thoughtSignature and functionResponse in multi-turn history
        history: list[dict[str, object]] = [
            {
                "role": "model_tool_calls",
                "tool_calls": [
                    {
                        "name": "lookup_ip_reputation",
                        "arguments": {"ip_address": "203.0.113.77"},
                        "thought_signature": "sig-abc-123",
                    }
                ],
            },
            {
                "role": "tool_responses",
                "responses": [
                    {
                        "name": "lookup_ip_reputation",
                        "response": {"success": True, "data": {"reputation": "malicious"}},
                    }
                ],
            },
        ]
        contents = GeminiReasoner._build_contents(event, history)
        assert len(contents) == 3
        assert contents[1]["role"] == "model"
        assert contents[1]["parts"][0]["thoughtSignature"] == "sig-abc-123"
        assert contents[1]["parts"][0]["functionCall"]["name"] == "lookup_ip_reputation"
        assert contents[2]["role"] == "user"
        assert contents[2]["parts"][0]["functionResponse"]["name"] == "lookup_ip_reputation"

        # End-to-end 2-turn mocked Gemini run verifying thoughtSignature sent on turn 2 & never persisted in DB
        seen_payloads: list[dict[str, object]] = []
        turn_idx = {"count": 0}

        class _MultiTurnResp:
            status_code = 200

            def __init__(self, payload: dict[str, object]) -> None:
                self._payload = payload

            def json(self) -> dict[str, object]:
                return self._payload

        class _MultiTurnClient:
            def __init__(self, *args: object, **kwargs: object) -> None:
                assert kwargs.get("verify") is not False

            def __enter__(self) -> "_MultiTurnClient":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _MultiTurnResp:
                seen_payloads.append(json)
                turn_idx["count"] += 1
                if turn_idx["count"] == 1:
                    return _MultiTurnResp(
                        {
                            "candidates": [
                                {
                                    "content": {
                                        "parts": [
                                            {"thought": True, "text": "PRIVATE_THOUGHT_DO_NOT_SAVE"},
                                            {
                                                "functionCall": {
                                                    "name": "lookup_ip_reputation",
                                                    "args": {"ip_address": "203.0.113.77"},
                                                },
                                                "thoughtSignature": "opaque-sig-turn1",
                                            },
                                        ]
                                    }
                                }
                            ]
                        }
                    )
                return _MultiTurnResp(
                    {
                        "candidates": [
                            {
                                "content": {
                                    "parts": [
                                        {
                                            "text": (
                                                '{"decision_summary":"Done.",'
                                                '"executive_summary":"Summary",'
                                                '"threat_assessment":"Assessed",'
                                                '"recommendations":["Monitor"]}'
                                            )
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                )

        monkeypatch.setattr(httpx, "Client", _MultiTurnClient)
        inv = run_synchronous_investigation(
            conn,
            event_id="evt-scenario-burst-002",
            reasoner=reasoner,
        )
        assert inv.status == InvestigationStatus.COMPLETED
        assert len(seen_payloads) == 2
        turn2_contents = seen_payloads[1]["contents"]
        assert turn2_contents[1]["parts"][0]["thoughtSignature"] == "opaque-sig-turn1"  # type: ignore[index]

        serialized_inv = json.dumps(inv.model_dump(mode="json"))
        assert "PRIVATE_THOUGHT_DO_NOT_SAVE" not in serialized_inv
        assert "opaque-sig-turn1" not in serialized_inv
        assert "secret-gemini-key-999" not in serialized_inv

        # Error cases: malformed JSON, unexpected structure, safety-filtered, empty parts
        bad_bodies: list[object] = [
            "NOT_JSON",
            ["unexpected", "list"],
            {"promptFeedback": {"blockReason": "SAFETY"}},
            {"candidates": [{"finishReason": "SAFETY", "content": {"parts": [{"text": "x"}]}}]},
            {"candidates": [{"finishReason": "STOP", "content": {"parts": []}}]},
        ]
        for bad in bad_bodies:
            class _BadResp:
                status_code = 200

                def json(self) -> object:
                    if bad == "NOT_JSON":
                        raise ValueError("bad json")
                    return bad

            class _BadClient(_MultiTurnClient):
                def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _BadResp:  # type: ignore[override]
                    return _BadResp()

            monkeypatch.setattr(httpx, "Client", _BadClient)
            with pytest.raises(LLMExecutionError):
                reasoner.next_turn(event=event, tool_declarations=[], history=[])

        # Verify valid SSL_CERT_FILE creates an SSLContext cleanly
        import certifi

        monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
        from app.agent.llm_client import _resolve_ssl_context

        ctx = _resolve_ssl_context()
        assert isinstance(ctx, ssl.SSLContext)
    finally:
        conn.close()


def test_confidence_penalizes_unknown_or_missing_evidence(phase2_db: Path) -> None:
    """Verify confidence drops below 1.0 when intel/IAM/telemetry return unknown or empty matches."""
    from app.agent.scoring import compute_deterministic_score
    from app.agent.tools.intel_tools import register_intel_tools
    from app.agent.tools.registry import ToolExecutionContext, ToolRegistry
    from app.database import insert_security_event, list_evidence_items, record_evidence_item
    from app.models import SecurityEventCreate

    conn = get_connection(phase2_db)
    try:
        ev = insert_security_event(
            conn,
            SecurityEventCreate(
                event_id="evt-unknown-001",
                event_type="anomalous_login",
                source_ip="198.51.100.250",
                username="ghost_user",
                timestamp="2026-11-28T11:00:00Z",
                description="Login attempt for unknown user from unlisted TEST-NET IP.",
                severity="medium",
            ),
        )
        inv_id = "inv-unknown-conf"
        conn.execute(
            """
            INSERT INTO investigations (investigation_id, event_id, status, reasoner_mode, started_at)
            VALUES (?, ?, 'running', 'test', '2026-11-28T11:00:00+00:00');
            """,
            (inv_id, ev.event_id),
        )
        conn.commit()

        registry = ToolRegistry()
        register_intel_tools(registry)
        ctx = ToolExecutionContext(conn=conn, investigation_id=inv_id, event=ev)

        for tool_name, raw_args in [
            ("lookup_ip_reputation", {"ip_address": ev.source_ip}),
            ("get_user_profile_and_sessions", {"username": ev.username}),
            ("inspect_auth_and_host_logs", {"username": ev.username, "source_ip": ev.source_ip}),
        ]:
            args, err = registry.validate_args(tool_name, raw_args)
            assert err is None and args is not None
            spec = registry.get(tool_name)
            assert spec is not None
            res = registry.execute_validated(spec, args, ctx)
            for draft in res.evidence_drafts:
                record_evidence_item(
                    conn,
                    investigation_id=inv_id,
                    event_id=ev.event_id,
                    source_tool=draft.source_tool,
                    structured_finding=draft.structured_finding,
                    classification=draft.classification,
                    deduplication_key=draft.deduplication_key,
                )

        evidence = list_evidence_items(conn, inv_id)
        _breakdown, confidence, notes = compute_deterministic_score(ev, evidence)
        assert confidence < 0.7
        assert any("unknown" in n.lower() for n in notes)
        assert any("not found" in n.lower() for n in notes)
        assert any("no telemetry logs" in n.lower() for n in notes)
    finally:
        conn.close()
