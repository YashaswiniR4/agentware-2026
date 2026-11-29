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
    from app.database import (
        create_investigation_record,
        get_security_event_by_id,
        list_evidence_items,
        record_evidence_item,
    )
    from app.models import EvidenceItemResponse, PolicyDecision, SecurityEventResponse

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
        intel_reg = ToolRegistry()
        register_intel_tools(intel_reg)

        def _gather(event_id: str, inv_id: str) -> tuple[SecurityEventResponse, list[EvidenceItemResponse]]:
            ev = get_security_event_by_id(conn, event_id)
            assert ev is not None
            create_investigation_record(
                conn,
                investigation_id=inv_id,
                event_id=event_id,
                reasoner_mode="test",
            )
            ctx = ToolExecutionContext(conn=conn, investigation_id=inv_id, event=ev)
            for tname, raw_args in [
                ("lookup_ip_reputation", {"ip_address": ev.source_ip}),
                ("get_user_profile_and_sessions", {"username": ev.username}),
                ("inspect_auth_and_host_logs", {"username": ev.username, "source_ip": ev.source_ip}),
            ]:
                args, err = intel_reg.validate_args(tname, raw_args)
                assert err is None and args is not None
                spec = intel_reg.get(tname)
                assert spec is not None
                res = intel_reg.execute_validated(spec, args, ctx)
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
            return ev, list_evidence_items(conn, inv_id)

        burst_ev, burst_evidence = _gather("evt-scenario-burst-002", "inv-stage3-burst")
        spray_ev, spray_evidence = _gather("evt-scenario-spray-003", "inv-stage3-spray")
        priv_ev, priv_evidence = _gather("evt-scenario-priv-004", "inv-stage3-priv")

        # Missing investigation context fails closed
        deny_missing_ctx = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.77", reason="No context"),
            threat_score=100,
        )
        assert deny_missing_ctx.decision == PolicyDecision.DENIED

        # Hard denials
        deny_loopback = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="127.0.0.1", reason="Attempt loopback block"),
            threat_score=100,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert deny_loopback.decision == PolicyDecision.DENIED

        deny_allowlisted = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="198.51.100.10", reason="Attempt VPN block"),
            threat_score=100,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert deny_allowlisted.decision == PolicyDecision.DENIED

        deny_protected = evaluate_simulated_action(
            conn,
            tool_name="suspend_user_account",
            validated_args=SuspendUserAccountArgs(username="system", reason="Attempt protected suspend"),
            threat_score=100,
            event=priv_ev,
            evidence_items=priv_evidence,
        )
        assert deny_protected.decision == PolicyDecision.DENIED

        # Approval gating for high-impact / privileged / low-score actions (with evidence)
        req_suspend = evaluate_simulated_action(
            conn,
            tool_name="suspend_user_account",
            validated_args=SuspendUserAccountArgs(username="carol", reason="Compromised user"),
            threat_score=100,
            event=spray_ev,
            evidence_items=spray_evidence,
        )
        assert req_suspend.decision == PolicyDecision.REQUIRES_APPROVAL

        req_admin_revoke = evaluate_simulated_action(
            conn,
            tool_name="revoke_user_sessions",
            validated_args=RevokeUserSessionsArgs(username="secadmin", reason="Admin compromise"),
            threat_score=100,
            event=priv_ev,
            evidence_items=priv_evidence,
        )
        assert req_admin_revoke.decision == PolicyDecision.REQUIRES_APPROVAL

        req_low_score = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.77", reason="Low confidence"),
            threat_score=40,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert req_low_score.decision == PolicyDecision.REQUIRES_APPROVAL

        # Permitted low-impact actions at >= 60 with target-specific evidence
        permit_ip = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.77", reason="Brute force source"),
            threat_score=85,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert permit_ip.decision == PolicyDecision.PERMITTED

        permit_sess = evaluate_simulated_action(
            conn,
            tool_name="revoke_user_sessions",
            validated_args=RevokeUserSessionsArgs(username="carol", reason="Spray compromise"),
            threat_score=90,
            event=spray_ev,
            evidence_items=spray_evidence,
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
            event=spray_ev,
            evidence_items=spray_evidence,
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


def test_ssl_context_defaults_to_os_trust_and_validates_ca_file(
    phase2_db: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify unset SSL_CERT_FILE uses OS trust store, configured CA uses cafile, and invalid CA fails closed."""
    import ssl

    import certifi
    import httpx

    from app.agent.llm_client import (
        GeminiReasoner,
        LLMConfigurationError,
        _resolve_ssl_context,
    )
    from app.database import get_security_event_by_id

    create_calls: list[dict[str, object]] = []
    real_create_default_context = ssl.create_default_context

    def _spy_create_default_context(*args: object, **kwargs: object) -> ssl.SSLContext:
        create_calls.append({"args": args, "kwargs": dict(kwargs)})
        return real_create_default_context(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(ssl, "create_default_context", _spy_create_default_context)

    # 1. Unset SSL_CERT_FILE uses verified default OS trust context (not None)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    default_ctx = _resolve_ssl_context()
    assert isinstance(default_ctx, ssl.SSLContext)
    assert default_ctx.verify_mode == ssl.CERT_REQUIRED
    assert default_ctx.check_hostname is True
    assert create_calls[-1]["kwargs"].get("cafile") is None

    # Confirm GeminiReasoner passes the resolved SSLContext directly to httpx.Client(verify=...)
    captured_verify: list[object] = []

    class _OkResponse:
        status_code = 200

        def json(self) -> dict[str, object]:
            return {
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

    class _SpyClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            captured_verify.append(kwargs.get("verify"))

        def __enter__(self) -> "_SpyClient":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _OkResponse:
            return _OkResponse()

    monkeypatch.setattr(httpx, "Client", _SpyClient)
    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        event = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert event is not None

        reasoner = GeminiReasoner(api_key="test-key-ssl", timeout_seconds=5.0)
        reasoner.next_turn(event=event, tool_declarations=[], history=[])
        assert len(captured_verify) == 1
        assert isinstance(captured_verify[0], ssl.SSLContext)
        assert captured_verify[0] is not False
        assert captured_verify[0].verify_mode == ssl.CERT_REQUIRED  # type: ignore[union-attr]

        # 2. Configured SSL_CERT_FILE uses specified cafile
        ca_path = certifi.where()
        monkeypatch.setenv("SSL_CERT_FILE", ca_path)
        create_calls.clear()
        configured_ctx = _resolve_ssl_context()
        assert isinstance(configured_ctx, ssl.SSLContext)
        assert configured_ctx.verify_mode == ssl.CERT_REQUIRED
        assert configured_ctx.check_hostname is True
        assert create_calls[-1]["kwargs"].get("cafile") == ca_path

        reasoner.next_turn(event=event, tool_declarations=[], history=[])
        assert isinstance(captured_verify[1], ssl.SSLContext)

        # 3. Missing CA file or corrupt PEM CA file must fail closed
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "nonexistent-ca.pem"))
        with pytest.raises(LLMConfigurationError):
            _resolve_ssl_context()

        corrupt_pem = tmp_path / "corrupt-ca.pem"
        corrupt_pem.write_text("NOT_A_VALID_PEM_CERTIFICATE", encoding="utf-8")
        monkeypatch.setenv("SSL_CERT_FILE", str(corrupt_pem))
        with pytest.raises(LLMConfigurationError):
            _resolve_ssl_context()
    finally:
        conn.close()


def test_gemini_transport_error_logs_safe_tls_details_and_sanitizes_api_errors(
    phase2_db: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify transport logs preserve TLS cause safely while API errors remain secret-free."""
    import logging
    import ssl

    import httpx

    from app.agent.llm_client import GeminiReasoner, LLMExecutionError
    from app.agent.orchestrator import run_synchronous_investigation
    from app.database import get_security_event_by_id
    from app.models import InvestigationStatus

    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    secret_key = "secret-gemini-api-key-do-not-leak"
    op_secret = "secret-operator-token-999"
    monkeypatch.setenv("LLM_API_KEY", secret_key)
    monkeypatch.setenv("OPERATOR_API_KEY", op_secret)

    class _TlsFailingClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            assert isinstance(kwargs.get("verify"), ssl.SSLContext)

        def __enter__(self) -> "_TlsFailingClient":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> object:
            tls_err = ssl.SSLCertVerificationError(
                1,
                f"[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate ?key={secret_key}",
            )
            tls_err.verify_code = 20  # type: ignore[attr-defined]
            tls_err.verify_message = (  # type: ignore[attr-defined]
                f"unable to get local issuer certificate x-goog-api-key={secret_key}"
            )
            tls_err.reason = "CERTIFICATE_VERIFY_FAILED"  # type: ignore[attr-defined]
            raise httpx.ConnectError(
                f"TLS failure with {secret_key} and {op_secret}"
            ) from tls_err

    monkeypatch.setattr(httpx, "Client", _TlsFailingClient)

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        event = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert event is not None

        reasoner = GeminiReasoner(api_key=secret_key, timeout_seconds=5.0)
        caplog.set_level(logging.WARNING, logger="app.agent.llm_client")

        with pytest.raises(LLMExecutionError) as exc_info:
            reasoner.next_turn(
                event=event,
                tool_declarations=[{"name": "lookup_ip_reputation", "parameters": {"type": "object"}}],
                history=[],
            )
        assert str(exc_info.value) == "Gemini API transport error (ConnectError)."
        assert isinstance(exc_info.value.__cause__, httpx.ConnectError)

        # Safe backend logs contain transport type + TLS reason/message, zero secrets
        log_output = caplog.text
        assert "ConnectError" in log_output
        assert "SSLCertVerificationError" in log_output
        assert "CERTIFICATE_VERIFY_FAILED" in log_output
        assert "unable to get local issuer certificate" in log_output
        assert "verify_code=20" in log_output
        assert secret_key not in log_output
        assert op_secret not in log_output
        assert "lookup_ip_reputation" not in log_output

        # Persisted/API investigation error stays concise and secret-free
        caplog.clear()
        inv = run_synchronous_investigation(
            conn,
            event_id="evt-scenario-burst-002",
            reasoner=reasoner,
        )
        assert inv.status == InvestigationStatus.FAILED
        assert inv.error_message == "Gemini API transport error (ConnectError)."
        assert secret_key not in (inv.error_message or "")
        assert op_secret not in (inv.error_message or "")
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("http_status", "provider_code", "provider_status", "provider_msg", "retry_after_hdr"),
    [
        (
            503,
            503,
            "UNAVAILABLE",
            "Model temporarily experiencing high demand.",
            "15",
        ),
        (
            429,
            429,
            "RESOURCE_EXHAUSTED",
            "Rate limit exceeded for project quota.",
            "45",
        ),
        (
            401,
            401,
            "UNAUTHENTICATED",
            "Request is missing required authentication credential.",
            None,
        ),
        (
            403,
            403,
            "PERMISSION_DENIED",
            "Caller does not have permission for Generative Language API.",
            None,
        ),
    ],
)
def test_gemini_http_error_status_diagnostics_and_logging(
    phase2_db: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    http_status: int,
    provider_code: int,
    provider_status: str,
    provider_msg: str,
    retry_after_hdr: str | None,
) -> None:
    """Verify non-2xx Gemini JSON error envelopes log safe diagnostics cleanly per status code."""
    import logging
    import ssl

    import httpx

    from app.agent.llm_client import GeminiReasoner, LLMExecutionError
    from app.database import get_security_event_by_id

    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    fake_api_key = "unit-test-key-http-status"

    class _MockErrResp:
        status_code = http_status
        headers = httpx.Headers(
            {
                **({"Retry-After": retry_after_hdr} if retry_after_hdr else {}),
                "X-Unrelated-Sensitive-Header": "must-never-be-logged",
            }
        )

        def json(self) -> dict[str, object]:
            return {
                "error": {
                    "code": provider_code,
                    "message": provider_msg,
                    "status": provider_status,
                    "details": [{"@type": "type.googleapis.com/google.rpc.DebugInfo", "detail": "RAW_BODY_OMITTED"}],
                }
            }

    class _MockHttpErrClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            assert isinstance(kwargs.get("verify"), ssl.SSLContext)

        def __enter__(self) -> "_MockHttpErrClient":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _MockErrResp:
            return _MockErrResp()

    monkeypatch.setattr(httpx, "Client", _MockHttpErrClient)

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        event = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert event is not None

        reasoner = GeminiReasoner(api_key=fake_api_key, timeout_seconds=5.0)
        caplog.set_level(logging.WARNING, logger="app.agent.llm_client")

        with pytest.raises(LLMExecutionError) as exc_info:
            reasoner.next_turn(event=event, tool_declarations=[], history=[])

        assert str(exc_info.value) == f"Gemini API returned HTTP {http_status} ({provider_status})."

        log_text = caplog.text
        assert f"http_status={http_status}" in log_text
        assert f"error_code={provider_code}" in log_text
        assert f"error_status={provider_status}" in log_text
        assert provider_msg in log_text
        if retry_after_hdr:
            assert f"retry_after={retry_after_hdr}" in log_text
        else:
            assert "retry_after=none" in log_text

        # Ensure full headers, raw nested error details, and API key never enter logs
        assert "must-never-be-logged" not in log_text
        assert "X-Unrelated-Sensitive-Header" not in log_text
        assert "RAW_BODY_OMITTED" not in log_text
        assert fake_api_key not in log_text
    finally:
        conn.close()


def test_gemini_http_error_malformed_json_redaction_and_retry_after_limits(
    phase2_db: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify malformed JSON safety, secret redaction, Retry-After length cap, and API error sanitization."""
    import logging
    import ssl

    import httpx

    from app.agent.llm_client import GeminiReasoner, LLMExecutionError
    from app.agent.orchestrator import run_synchronous_investigation
    from app.database import get_security_event_by_id
    from app.models import InvestigationStatus

    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    secret_key = "secret-gemini-http-key-xyz"
    op_secret = "secret-op-http-token-888"
    aiza_like = "AIzaSyMockedFakeSecretValue99999999"
    bearer_tok = "ya29.MockedBearerTokenValue"
    monkeypatch.setenv("LLM_API_KEY", secret_key)
    monkeypatch.setenv("OPERATOR_API_KEY", op_secret)

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        event = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert event is not None
        reasoner = GeminiReasoner(api_key=secret_key, timeout_seconds=5.0)

        # Case 1: Malformed JSON body + unexpected non-dict body safely degrade without crashing
        for bad_kind in ("malformed_json", "list_body", "non_dict_error"):
            class _MalformedResp:
                status_code = 503
                headers = httpx.Headers({"Retry-After": "30"})

                def json(self) -> object:
                    if bad_kind == "malformed_json":
                        raise ValueError("Expecting value")
                    if bad_kind == "list_body":
                        return ["RAW_HTML_OR_ARRAY"]
                    return {"error": "unexpected-string-error"}

            class _MalformedClient:
                def __init__(self, *args: object, **kwargs: object) -> None:
                    assert isinstance(kwargs.get("verify"), ssl.SSLContext)

                def __enter__(self) -> "_MalformedClient":
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

                def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _MalformedResp:
                    return _MalformedResp()

            monkeypatch.setattr(httpx, "Client", _MalformedClient)
            caplog.clear()
            caplog.set_level(logging.WARNING, logger="app.agent.llm_client")

            with pytest.raises(LLMExecutionError) as exc_info:
                reasoner.next_turn(event=event, tool_declarations=[], history=[])

            assert str(exc_info.value) == "Gemini API returned HTTP 503."
            assert "http_status=503" in caplog.text
            assert "retry_after=30" in caplog.text
            assert "RAW_HTML_OR_ARRAY" not in caplog.text
            assert "unexpected-string-error" not in caplog.text

        # Case 2: Simulated secrets inside error.message + oversized Retry-After header
        long_retry_after = "120" + ("9" * 80)

        class _LeakyProviderResp:
            status_code = 403
            headers = httpx.Headers(
                {
                    "Retry-After": long_retry_after,
                    "Set-Cookie": "session=SENSITIVE_COOKIE_VALUE",
                }
            )

            def json(self) -> dict[str, object]:
                return {
                    "error": {
                        "code": 403,
                        "status": "PERMISSION_DENIED",
                        "message": (
                            f"Denied for key={secret_key} op={op_secret} "
                            f"x-goog-api-key={secret_key} Bearer {bearer_tok} {aiza_like}\nINJECTED_LINE"
                        ),
                    }
                }

        class _LeakyProviderClient:
            def __init__(self, *args: object, **kwargs: object) -> None:
                assert isinstance(kwargs.get("verify"), ssl.SSLContext)

            def __enter__(self) -> "_LeakyProviderClient":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _LeakyProviderResp:
                return _LeakyProviderResp()

        monkeypatch.setattr(httpx, "Client", _LeakyProviderClient)
        caplog.clear()
        caplog.set_level(logging.WARNING, logger="app.agent.llm_client")

        inv = run_synchronous_investigation(
            conn,
            event_id="evt-scenario-burst-002",
            reasoner=reasoner,
        )
        assert inv.status == InvestigationStatus.FAILED
        # DB/API-facing error stays concise and never includes raw provider message text
        assert inv.error_message == "Gemini API returned HTTP 403 (PERMISSION_DENIED)."
        for sensitive in (secret_key, op_secret, aiza_like, bearer_tok, "SENSITIVE_COOKIE_VALUE"):
            assert sensitive not in (inv.error_message or "")

        # Backend logs must redact all secrets, bound Retry-After <= 32 chars, and omit Set-Cookie / newlines
        log_text = caplog.text
        assert "http_status=403" in log_text
        assert "error_status=PERMISSION_DENIED" in log_text
        assert "[REDACTED]" in log_text
        for sensitive in (secret_key, op_secret, aiza_like, bearer_tok, "SENSITIVE_COOKIE_VALUE"):
            assert sensitive not in log_text
        # Confirm Retry-After is truncated strictly to 32 characters (not all 83 chars)
        assert long_retry_after not in log_text
        assert f"retry_after={long_retry_after[:32]}" in log_text
    finally:
        conn.close()


def test_p0_per_ip_telemetry_isolation_and_temporal_boundaries(phase2_db: Path) -> None:
    """Verify Bob's brute-force telemetry counts strictly 6 failures for 203.0.113.77 and isolates 198.51.100.200."""
    from app.agent.correlation import correlate_telemetry
    from app.database import get_security_event_by_id

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        burst_ev = get_security_event_by_id(conn, "evt-scenario-burst-002")
        assert burst_ev is not None

        # 1. Default seeded environment: Scenario 3 log-spray-001 (09:41) is 11m after burst anchor (09:30)
        corr = correlate_telemetry(
            conn,
            anchor_timestamp=burst_ev.timestamp,
            username="bob",
            source_ip="203.0.113.77",
            window_minutes=60,
            incident_source_ip=burst_ev.source_ip,
        )
        assert corr["matched_log_count"] == 6
        assert corr["failure_count"] == 6
        assert corr["distinct_ips"] == ["203.0.113.77"]
        assert corr["failed_login_burst"] is True
        assert corr["password_spray_detected"] is False
        assert corr["same_user_other_ips"] == []

        # 2. Even if an isolated failure from 198.51.100.200 occurs within Bob's 5m window (09:29),
        #    it must remain separated from 203.0.113.77's failure count and never inflate burst/spray.
        conn.execute(
            """
            INSERT INTO sim_telemetry_logs
            (log_id, event_time, username, source_ip, action, outcome, resource, details)
            VALUES (
                'log-same-win-other-ip',
                '2026-11-28T09:29:00+00:00',
                'bob',
                '198.51.100.200',
                'sso_login',
                'failure',
                'sso-gateway',
                'Single isolated login failure from collateral IP.'
            );
            """
        )
        conn.commit()

        corr2 = correlate_telemetry(
            conn,
            anchor_timestamp=burst_ev.timestamp,
            username="bob",
            source_ip="203.0.113.77",
            window_minutes=60,
            incident_source_ip=burst_ev.source_ip,
        )
        assert corr2["failure_count"] == 6
        assert corr2["matched_log_count"] == 6
        assert corr2["distinct_ips"] == ["203.0.113.77"]
        assert corr2["same_user_other_ips"] == ["198.51.100.200"]

        per_ip = corr2["per_ip_breakdown"]
        assert isinstance(per_ip, dict)
        assert per_ip["203.0.113.77"]["failure_count"] == 6  # type: ignore[index]
        assert per_ip["203.0.113.77"]["failed_login_burst"] is True  # type: ignore[index]
        assert per_ip["203.0.113.77"]["scope"] == "direct_incident_source"  # type: ignore[index]

        other_stats = per_ip["198.51.100.200"]  # type: ignore[index]
        assert other_stats["failure_count"] == 1
        assert other_stats["failed_login_burst"] is False
        assert other_stats["password_spray_detected"] is False
        assert other_stats["scope"] == "same_user_other_ip"
    finally:
        conn.close()


def test_p0_cross_investigation_evidence_and_target_authorization_rules(
    phase2_db: Path,
) -> None:
    """Verify cross-investigation isolation, distinct_ips insufficiency, and invented IP/session denials."""
    from app.agent.policy import evaluate_simulated_action
    from app.agent.tools.intel_tools import register_intel_tools
    from app.agent.tools.registry import ToolExecutionContext, ToolRegistry
    from app.agent.tools.response_tools import BlockSourceIPArgs, RevokeUserSessionsArgs
    from app.database import (
        create_investigation_record,
        get_security_event_by_id,
        list_evidence_items,
        record_evidence_item,
    )
    from app.models import PolicyDecision

    conn = get_connection(phase2_db)
    try:
        seed_scenario_security_events(conn)
        intel_reg = ToolRegistry()
        register_intel_tools(intel_reg)

        burst_ev = get_security_event_by_id(conn, "evt-scenario-burst-002")
        spray_ev = get_security_event_by_id(conn, "evt-scenario-spray-003")
        assert burst_ev is not None and spray_ev is not None

        create_investigation_record(
            conn,
            investigation_id="inv-p0-burst",
            event_id=burst_ev.event_id,
            reasoner_mode="test",
        )
        create_investigation_record(
            conn,
            investigation_id="inv-p0-spray",
            event_id=spray_ev.event_id,
            reasoner_mode="test",
        )

        # Populate spray investigation evidence (malicious 198.51.100.200 + compromised carol)
        spray_ctx = ToolExecutionContext(conn=conn, investigation_id="inv-p0-spray", event=spray_ev)
        for tname, raw_args in [
            ("lookup_ip_reputation", {"ip_address": "198.51.100.200"}),
            ("get_user_profile_and_sessions", {"username": "carol"}),
            ("inspect_auth_and_host_logs", {"username": "carol", "source_ip": "198.51.100.200"}),
        ]:
            args, _ = intel_reg.validate_args(tname, raw_args)
            assert args is not None
            res = intel_reg.execute_validated(intel_reg.get(tname), args, spray_ctx)  # type: ignore[arg-type]
            for draft in res.evidence_drafts:
                record_evidence_item(
                    conn,
                    investigation_id="inv-p0-spray",
                    event_id=spray_ev.event_id,
                    source_tool=draft.source_tool,
                    structured_finding=draft.structured_finding,
                    classification=draft.classification,
                    deduplication_key=draft.deduplication_key,
                )

        # Populate burst investigation evidence (203.0.113.77 malicious + bob VPN)
        burst_ctx = ToolExecutionContext(conn=conn, investigation_id="inv-p0-burst", event=burst_ev)
        for tname, raw_args in [
            ("lookup_ip_reputation", {"ip_address": "203.0.113.77"}),
            ("get_user_profile_and_sessions", {"username": "bob"}),
            ("inspect_auth_and_host_logs", {"username": "bob", "source_ip": "203.0.113.77"}),
        ]:
            args, _ = intel_reg.validate_args(tname, raw_args)
            assert args is not None
            res = intel_reg.execute_validated(intel_reg.get(tname), args, burst_ctx)  # type: ignore[arg-type]
            for draft in res.evidence_drafts:
                record_evidence_item(
                    conn,
                    investigation_id="inv-p0-burst",
                    event_id=burst_ev.event_id,
                    source_tool=draft.source_tool,
                    structured_finding=draft.structured_finding,
                    classification=draft.classification,
                    deduplication_key=draft.deduplication_key,
                )

        burst_evidence = list_evidence_items(conn, "inv-p0-burst")
        spray_evidence = list_evidence_items(conn, "inv-p0-spray")

        # 1. Cross-investigation evidence must NEVER authorize actions for another incident
        cross_ip_block = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="198.51.100.200", reason="Cross-case leak"),
            threat_score=85,
            event=burst_ev,
            evidence_items=spray_evidence,
        )
        assert cross_ip_block.decision == PolicyDecision.DENIED

        cross_sess_revoke = evaluate_simulated_action(
            conn,
            tool_name="revoke_user_sessions",
            validated_args=RevokeUserSessionsArgs(username="carol", reason="Cross-case leak"),
            threat_score=85,
            event=burst_ev,
            evidence_items=spray_evidence,
        )
        assert cross_sess_revoke.decision == PolicyDecision.DENIED

        # 2. Invented IP denied even at global threat score 85 with full burst evidence
        invented_block = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.254", reason="Invented target"),
            threat_score=85,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert invented_block.decision == PolicyDecision.DENIED

        # 3. Failed-login-only incident cannot revoke Bob's legitimate VPN session
        bob_revoke = evaluate_simulated_action(
            conn,
            tool_name="revoke_user_sessions",
            validated_args=RevokeUserSessionsArgs(username="bob", reason="Brute force failures only"),
            threat_score=85,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert bob_revoke.decision == PolicyDecision.DENIED

        # 4. Exact incident malicious IP 203.0.113.77 IS permitted
        ok_burst_block = evaluate_simulated_action(
            conn,
            tool_name="block_source_ip",
            validated_args=BlockSourceIPArgs(ip_address="203.0.113.77", reason="Verified scanner"),
            threat_score=85,
            event=burst_ev,
            evidence_items=burst_evidence,
        )
        assert ok_burst_block.decision == PolicyDecision.PERMITTED
    finally:
        conn.close()
