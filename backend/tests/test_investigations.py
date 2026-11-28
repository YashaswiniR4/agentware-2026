"""End-to-end API integration tests for Phase 2 investigations, approvals, reports, and safety."""

import time
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.agent.llm_client import FinalAssessment, PlannedToolCall, ReasonerTurnOutput
from app.main import app
from app.models import SecurityEventResponse
from app.routes.investigations import get_reasoner

OPERATOR_KEY = "integration-operator-secret"
OPERATOR_HEADERS = {"X-Operator-Key": OPERATOR_KEY}


class StatefulScenarioReasoner:
    """Deterministic multi-turn reasoner driving real tool observations (no hardcoded verdicts)."""

    mode_name = "fake_stateful_tool_reasoner"

    def __init__(self, *, attempt_denied_loopback: bool = False, delay_seconds: float = 0.0) -> None:
        self.attempt_denied_loopback = attempt_denied_loopback
        self.delay_seconds = delay_seconds

    def next_turn(
        self,
        *,
        event: SecurityEventResponse,
        tool_declarations: list[dict[str, object]],
        history: list[dict[str, object]],
    ) -> ReasonerTurnOutput:
        if self.delay_seconds > 0:
            time.sleep(self.delay_seconds)

        # Turn 1: gather IP intel, user profile/sessions, and correlated auth/host logs
        if not history:
            return ReasonerTurnOutput(
                decision_summary="Gathering IP reputation, user profile, and correlated telemetry.",
                tool_calls=[
                    PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                    PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                    PlannedToolCall(
                        "inspect_auth_and_host_logs",
                        {"username": event.username, "source_ip": event.source_ip, "window_minutes": 60},
                    ),
                ],
            )

        # Collect tool observations from history
        observations: dict[str, dict[str, object]] = {}
        for item in history:
            if item.get("role") == "tool_responses":
                for resp in item.get("responses", []):  # type: ignore[union-attr]
                    observations[str(resp["name"])] = dict(resp["response"])  # type: ignore[index]

        if self.attempt_denied_loopback and "block_source_ip" not in observations:
            return ReasonerTurnOutput(
                decision_summary="Testing invalid loopback block request.",
                tool_calls=[
                    PlannedToolCall(
                        "block_source_ip",
                        {"ip_address": "127.0.0.1", "reason": "Test denied loopback block"},
                    )
                ],
            )

        # After containment, verify if not yet verified
        containment_ran = any(
            name in observations and observations[name].get("success") is True
            and observations[name].get("status") != "pending_approval"
            for name in ("block_source_ip", "revoke_user_sessions")
        )
        if containment_ran and "verify_containment_state" not in observations:
            return ReasonerTurnOutput(
                decision_summary="Verifying simulated containment state in SQLite.",
                tool_calls=[
                    PlannedToolCall(
                        "verify_containment_state",
                        {"username": event.username, "ip_address": event.source_ip},
                    )
                ],
            )

        # Decide based on actual observed tool outputs
        ip_data = dict(observations.get("lookup_ip_reputation", {}).get("data", {}))
        user_data = dict(observations.get("get_user_profile_and_sessions", {}).get("data", {}))
        log_data = dict(observations.get("inspect_auth_and_host_logs", {}).get("data", {}))

        if (
            user_data.get("role") == "admin"
            and log_data.get("privilege_action_detected") is True
            and "suspend_user_account" not in observations
        ):
            return ReasonerTurnOutput(
                decision_summary="Privileged account compromise observed; requesting account suspension.",
                tool_calls=[
                    PlannedToolCall(
                        "suspend_user_account",
                        {
                            "username": event.username,
                            "reason": "Privileged login from malicious TEST-NET IP followed by IAM role modification.",
                        },
                    )
                ],
            )

        if (
            log_data.get("password_spray_detected") is True
            and log_data.get("success_after_failure") is True
            and "revoke_user_sessions" not in observations
        ):
            return ReasonerTurnOutput(
                decision_summary="Password spray compromise confirmed; revoking user sessions and blocking source IP.",
                tool_calls=[
                    PlannedToolCall(
                        "revoke_user_sessions",
                        {
                            "username": event.username,
                            "reason": "Active session created after password spray.",
                        },
                    ),
                    PlannedToolCall(
                        "block_source_ip",
                        {
                            "ip_address": event.source_ip,
                            "reason": "Password spray source IP.",
                        },
                    ),
                ],
            )

        if (
            log_data.get("failed_login_burst") is True
            and ip_data.get("reputation") == "malicious"
            and "block_source_ip" not in observations
            and not self.attempt_denied_loopback
        ):
            return ReasonerTurnOutput(
                decision_summary="Malicious failed-login burst detected; blocking simulated source IP.",
                tool_calls=[
                    PlannedToolCall(
                        "block_source_ip",
                        {
                            "ip_address": event.source_ip,
                            "reason": "Brute-force burst from flagged TEST-NET actor.",
                        },
                    )
                ],
            )

        return ReasonerTurnOutput(
            decision_summary="Completed evidence collection and response evaluation.",
            final_assessment=FinalAssessment(
                executive_summary=f"Investigated {event.event_type} for user {event.username}.",
                threat_assessment="Assessment derived from simulated IP intel, IAM profile, and auth logs.",
                recommendations=[
                    "Review observed facts and verification status in this report.",
                    "Retain simulated containment or approve pending actions as appropriate.",
                ],
            ),
        )


@pytest.fixture()
def integration_client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    """Provide TestClient with isolated SQLite DB, seeded scenarios, and operator key."""
    db_file = tmp_path / "integration_phase2.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_file))
    monkeypatch.setenv("OPERATOR_API_KEY", OPERATOR_KEY)
    monkeypatch.setenv("AGENT_MAX_ITERATIONS", "8")
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "12")
    monkeypatch.setenv("INVESTIGATION_TIMEOUT_SECONDS", "30")

    app.dependency_overrides[get_reasoner] = lambda: StatefulScenarioReasoner()
    try:
        with TestClient(app) as client:
            reset_resp = client.post(
                "/api/environment/reset",
                headers=OPERATOR_HEADERS,
                json={
                    "confirm_reset": True,
                    "requested_by": "pytest",
                    "reason": "Seed integration scenarios",
                    "seed_scenario_events": True,
                },
            )
            assert reset_resp.status_code == 200
            yield client
    finally:
        app.dependency_overrides.clear()


def test_scenario1_benign_login_false_positive(integration_client: TestClient) -> None:
    """Benign corporate VPN login resolves as false_positive with score 0 and no actions."""
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-benign-001"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "completed"
    assert body["threat_score"] == 0
    assert body["verdict"] == "false_positive"
    assert body["actions"] == []
    assert len(body["evidence_items"]) == 3

    report = body["report"]
    assert report["observed_facts"]["score_breakdown"]["final_score"] == 0
    assert "Observed Facts" in report["markdown_report"]
    assert "AI Interpretation" in report["markdown_report"]
    assert any("TEST-NET" in note for note in report["uncertainty_notes"])


def test_scenario2_failed_login_burst_autonomous_block_and_verify(
    integration_client: TestClient,
) -> None:
    """Failed-login burst triggers autonomous simulated IP block and verifies firewall state."""
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "completed"
    assert body["threat_score"] == 85
    assert body["verdict"] == "confirmed_threat_contained"
    assert len(body["actions"]) == 1
    assert body["actions"][0]["tool_name"] == "block_source_ip"
    assert body["actions"][0]["status"] == "verified"

    state = integration_client.get("/api/environment/state").json()
    blocked_ips = {
        r["ip_address"]
        for r in state["firewall_rules"]
        if r["action"] == "block" and r["active"] == 1
    }
    assert "203.0.113.77" in blocked_ips


def test_scenario3_password_spray_success_revokes_session_and_blocks_ip(
    integration_client: TestClient,
) -> None:
    """Password spray + compromise autonomously revokes user session, blocks IP, and verifies."""
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-spray-003"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "completed"
    assert body["threat_score"] == 100
    assert body["verdict"] == "confirmed_threat_contained"
    assert {a["tool_name"] for a in body["actions"]} == {
        "revoke_user_sessions",
        "block_source_ip",
    }
    assert all(a["status"] == "verified" for a in body["actions"])

    state = integration_client.get("/api/environment/state").json()
    carol_sessions = [s for s in state["sessions"] if s["username"] == "carol"]
    assert all(s["status"] == "revoked" for s in carol_sessions)


def test_scenario4_privileged_compromise_approval_and_auth_protection(
    integration_client: TestClient,
) -> None:
    """Privileged compromise pauses for human approval, enforces auth, and executes on approve."""
    inv_resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    )
    assert inv_resp.status_code == 201
    inv = inv_resp.json()
    assert inv["status"] == "awaiting_approval"
    assert inv["threat_score"] == 100
    assert inv["verdict"] == "escalated_for_approval"
    assert len(inv["actions"]) == 1
    action_id = inv["actions"][0]["action_id"]
    assert inv["actions"][0]["status"] == "pending_approval"

    # Unauthorized approval attempts rejected
    unauth = integration_client.post(
        f"/api/investigations/{inv['investigation_id']}/actions/{action_id}/approve",
        json={"reviewer": "alice", "decision_reason": "Trying without key"},
    )
    assert unauth.status_code == 401

    wrong_key = integration_client.post(
        f"/api/investigations/{inv['investigation_id']}/actions/{action_id}/approve",
        headers={"X-Operator-Key": "bad-key"},
        json={"reviewer": "alice", "decision_reason": "Trying with wrong key"},
    )
    assert wrong_key.status_code == 403

    # Authorized approval executes simulated suspension and verifies
    approve_resp = integration_client.post(
        f"/api/investigations/{inv['investigation_id']}/actions/{action_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Confirmed unauthorized IAM change."},
    )
    assert approve_resp.status_code == 200
    final_inv = approve_resp.json()
    assert final_inv["status"] == "completed"
    assert final_inv["verdict"] == "confirmed_threat_contained"
    assert final_inv["actions"][0]["status"] == "verified"
    assert final_inv["actions"][0]["reviewer"] == "soc-lead"

    # Duplicate approval rejected with 409
    dup_resp = integration_client.post(
        f"/api/investigations/{inv['investigation_id']}/actions/{action_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Duplicate click"},
    )
    assert dup_resp.status_code == 409

    # Report endpoint reflects verified suspension
    report_resp = integration_client.get(
        f"/api/investigations/{inv['investigation_id']}/report"
    )
    assert report_resp.status_code == 200
    state = integration_client.get("/api/environment/state").json()
    secadmin = next(u for u in state["users"] if u["username"] == "secadmin")
    assert secadmin["is_suspended"] == 1


def test_human_rejection_keeps_account_active(integration_client: TestClient) -> None:
    """Rejecting a pending suspension keeps simulated user active and audits the override."""
    inv = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    ).json()
    action_id = inv["actions"][0]["action_id"]

    reject_resp = integration_client.post(
        f"/api/investigations/{inv['investigation_id']}/actions/{action_id}/reject",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Scheduled security drill."},
    )
    assert reject_resp.status_code == 200
    body = reject_resp.json()
    assert body["status"] == "completed"
    assert body["actions"][0]["status"] == "rejected"

    state = integration_client.get("/api/environment/state").json()
    secadmin = next(u for u in state["users"] if u["username"] == "secadmin")
    assert secadmin["is_suspended"] == 0


def test_denied_action_recorded_in_audit_trail(integration_client: TestClient) -> None:
    """Denied simulated action is audited in both action_requests and investigation_steps."""
    app.dependency_overrides[get_reasoner] = lambda: StatefulScenarioReasoner(
        attempt_denied_loopback=True
    )
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "completed"
    assert any(
        a["tool_name"] == "block_source_ip" and a["status"] == "denied"
        for a in body["actions"]
    )
    assert any(
        s["step_type"] == "policy_decision" and s["policy_decision"] == "denied"
        for s in body["steps"]
    )


def test_emergency_stop_blocks_new_and_approved_actions(
    integration_client: TestClient,
) -> None:
    """Emergency stop blocks both autonomous and approval-triggered simulated actions."""
    # Queue an approval before emergency stop is enabled
    priv_inv = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    ).json()
    priv_action_id = priv_inv["actions"][0]["action_id"]

    # Activate emergency stop
    stop_resp = integration_client.post(
        "/api/safety/emergency-stop",
        headers=OPERATOR_HEADERS,
        json={"enabled": True, "updated_by": "incident-commander", "reason": "Freeze actions"},
    )
    assert stop_resp.status_code == 200
    assert stop_resp.json()["enabled"] is True

    # Autonomous block attempt is denied
    burst_inv = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    ).json()
    assert burst_inv["actions"][0]["status"] == "denied"
    assert "Emergency stop" in burst_inv["actions"][0]["policy_reason"]

    # Approval execution is blocked by emergency stop, preserving pending_approval
    blocked_approve = integration_client.post(
        f"/api/investigations/{priv_inv['investigation_id']}/actions/{priv_action_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Attempt during freeze"},
    )
    assert blocked_approve.status_code == 409
    assert "Emergency stop" in blocked_approve.json()["detail"]

    still_pending = integration_client.get(
        f"/api/investigations/{priv_inv['investigation_id']}"
    ).json()
    assert still_pending["status"] == "awaiting_approval"
    assert still_pending["actions"][0]["status"] == "pending_approval"

    # Lift emergency stop and confirm operator can reconsider & approve the action
    lift_resp = integration_client.post(
        "/api/safety/emergency-stop",
        headers=OPERATOR_HEADERS,
        json={"enabled": False, "updated_by": "incident-commander", "reason": "Freeze lifted"},
    )
    assert lift_resp.status_code == 200
    assert lift_resp.json()["enabled"] is False

    resumed_approve = integration_client.post(
        f"/api/investigations/{priv_inv['investigation_id']}/actions/{priv_action_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Reconsidered after freeze lifted"},
    )
    assert resumed_approve.status_code == 200
    resumed_body = resumed_approve.json()
    assert resumed_body["status"] == "completed"
    assert resumed_body["actions"][0]["status"] == "verified"


def test_multi_target_action_verification(integration_client: TestClient) -> None:
    """Verify secondary IP and secondary username actions are each verified against their own target."""

    class _SecondaryTargetReasoner:
        mode_name = "fake_secondary_targets"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Inspecting intel and spray logs.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": event.username, "source_ip": event.source_ip},
                        ),
                    ],
                )
            seen = {
                str(r["name"])
                for h in history
                if h.get("role") == "tool_responses"
                for r in h.get("responses", [])  # type: ignore[union-attr]
            }
            if "block_source_ip" not in seen:
                return ReasonerTurnOutput(
                    decision_summary="Containing secondary IP and secondary targeted user.",
                    tool_calls=[
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.88", "reason": "Secondary attacker IP"},
                        ),
                        PlannedToolCall(
                            "revoke_user_sessions",
                            {"username": "bob", "reason": "Secondary user sprayed by actor"},
                        ),
                    ],
                )
            # Deliberately call verify ONLY on original event targets; orchestrator must verify secondary targets!
            if "verify_containment_state" not in seen:
                return ReasonerTurnOutput(
                    decision_summary="Verifying original event targets only.",
                    tool_calls=[
                        PlannedToolCall(
                            "verify_containment_state",
                            {"username": event.username, "ip_address": event.source_ip},
                        )
                    ],
                )
            return ReasonerTurnOutput(
                decision_summary="Concluding after containment.",
                final_assessment=FinalAssessment(
                    executive_summary="Secondary targets contained.",
                    threat_assessment="Multi-target containment applied.",
                    recommendations=["Confirm secondary target verification."],
                ),
            )

    app.dependency_overrides[get_reasoner] = lambda: _SecondaryTargetReasoner()
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-spray-003"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "completed"
    actions_by_tool = {a["tool_name"]: a for a in body["actions"]}
    assert actions_by_tool["block_source_ip"]["target_entity"] == "203.0.113.88"
    assert actions_by_tool["block_source_ip"]["status"] == "verified"
    assert actions_by_tool["block_source_ip"]["verification"]["verified_ip"] == "203.0.113.88"
    assert actions_by_tool["block_source_ip"]["verification"]["ip_blocked"] is True

    assert actions_by_tool["revoke_user_sessions"]["target_entity"] == "bob"
    assert actions_by_tool["revoke_user_sessions"]["status"] == "verified"
    assert actions_by_tool["revoke_user_sessions"]["verification"]["verified_username"] == "bob"
    assert actions_by_tool["revoke_user_sessions"]["verification"]["active_session_count"] == 0


def test_max_tool_calls_and_invalid_arg_self_correction(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify AGENT_MAX_TOOL_CALLS limit and self-correction after ValidationError."""

    class _SelfCorrectingReasoner:
        mode_name = "fake_self_correcting"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Attempting IP lookup with bad arg.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": "not-an-ip"}),
                    ],
                )
            if len(history) == 2:
                # Observe error and self-correct
                first_resp = history[1]["responses"][0]["response"]  # type: ignore[index]
                assert first_resp["success"] is False
                return ReasonerTurnOutput(
                    decision_summary="Self-correcting IP address and completing intel checks.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": event.username, "source_ip": event.source_ip},
                        ),
                    ],
                )
            return ReasonerTurnOutput(
                decision_summary="Recovered and completed.",
                final_assessment=FinalAssessment(
                    executive_summary="Self-corrected successfully.",
                    threat_assessment="Completed after invalid argument recovery.",
                    recommendations=["None"],
                ),
            )

    app.dependency_overrides[get_reasoner] = lambda: _SelfCorrectingReasoner()
    ok_resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-benign-001"},
    )
    assert ok_resp.status_code == 201
    ok_body = ok_resp.json()
    assert ok_body["status"] == "completed"
    assert ok_body["threat_score"] == 0
    assert any(s["step_type"] == "error" for s in ok_body["steps"])

    # Now enforce AGENT_MAX_TOOL_CALLS=2 so turn 2 exceeds budget cleanly
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "2")
    budget_resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-benign-001"},
    )
    assert budget_resp.status_code == 201
    budget_body = budget_resp.json()
    assert budget_body["status"] == "failed"
    assert "tool call budget" in (budget_body["error_message"] or "").lower()
    assert OPERATOR_KEY not in (budget_body["error_message"] or "")


def test_phase2_api_coverage_and_multiple_pending_approvals(
    integration_client: TestClient,
) -> None:
    """Test event detail, scenarios list, investigation filters/pagination, and multi-approval resume."""
    # GET /api/events/{event_id}
    ev_ok = integration_client.get("/api/events/evt-scenario-benign-001")
    assert ev_ok.status_code == 200
    assert ev_ok.json()["username"] == "alice"

    ev_missing = integration_client.get("/api/events/does-not-exist")
    assert ev_missing.status_code == 404

    # GET /api/environment/scenarios
    scenarios = integration_client.get("/api/environment/scenarios")
    assert scenarios.status_code == 200
    assert len(scenarios.json()["scenarios"]) == 4

    # Multiple pending approvals on privileged account (revoke_user_sessions + suspend_user_account)
    class _MultiApprovalReasoner:
        mode_name = "fake_multi_approval"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Collecting intel.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": event.username, "source_ip": event.source_ip},
                        ),
                    ],
                )
            if len(history) == 2:
                return ReasonerTurnOutput(
                    decision_summary="Requesting both admin session revocation and suspension.",
                    tool_calls=[
                        PlannedToolCall(
                            "revoke_user_sessions",
                            {"username": "secadmin", "reason": "Revoke compromised admin session"},
                        ),
                        PlannedToolCall(
                            "suspend_user_account",
                            {"username": "secadmin", "reason": "Suspend compromised admin account"},
                        ),
                    ],
                )
            return ReasonerTurnOutput(
                decision_summary="Awaiting operator decisions.",
                final_assessment=FinalAssessment(
                    executive_summary="Escalated two admin actions.",
                    threat_assessment="Privileged compromise requires operator review.",
                    recommendations=["Approve both containment actions."],
                ),
            )

    app.dependency_overrides[get_reasoner] = lambda: _MultiApprovalReasoner()
    priv_resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    )
    assert priv_resp.status_code == 201
    priv = priv_resp.json()
    assert priv["status"] == "awaiting_approval"
    assert len(priv["actions"]) == 2
    act1, act2 = priv["actions"][0]["action_id"], priv["actions"][1]["action_id"]

    # Approving first keeps investigation awaiting_approval
    after_first = integration_client.post(
        f"/api/investigations/{priv['investigation_id']}/actions/{act1}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Revoke admin session first."},
    )
    assert after_first.status_code == 200
    assert after_first.json()["status"] == "awaiting_approval"

    # Rejecting second completes the investigation
    after_second = integration_client.post(
        f"/api/investigations/{priv['investigation_id']}/actions/{act2}/reject",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Session revocation sufficient."},
    )
    assert after_second.status_code == 200
    assert after_second.json()["status"] == "completed"

    # Also create a benign investigation to test filters and pagination
    app.dependency_overrides[get_reasoner] = lambda: StatefulScenarioReasoner()
    integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-benign-001"},
    )

    filtered = integration_client.get(
        "/api/investigations",
        params={"status": "completed", "verdict": "false_positive", "limit": 1, "offset": 0},
    )
    assert filtered.status_code == 200
    f_body = filtered.json()
    assert f_body["total"] == 1
    assert f_body["limit"] == 1
    assert f_body["investigations"][0]["verdict"] == "false_positive"


def test_explicit_cors_headers_without_wildcard(integration_client: TestClient) -> None:
    """Verify CORS allows configured Vite origin with X-Operator-Key and never returns '*'."""
    preflight = integration_client.options(
        "/api/safety/emergency-stop",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type, X-Operator-Key",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert preflight.headers.get("access-control-allow-origin") != "*"

    disallowed = integration_client.options(
        "/api/events",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in disallowed.headers


def test_reset_protection_and_total_investigation_timeout(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify reset confirmation guard and total investigation timeout enforcement."""
    no_confirm = integration_client.post(
        "/api/environment/reset",
        headers=OPERATOR_HEADERS,
        json={
            "confirm_reset": False,
            "requested_by": "pytest",
            "reason": "Accidental click",
        },
    )
    assert no_confirm.status_code == 400

    monkeypatch.setenv("INVESTIGATION_TIMEOUT_SECONDS", "0.1")
    app.dependency_overrides[get_reasoner] = lambda: StatefulScenarioReasoner(delay_seconds=0.15)
    # Wait > total timeout across 2 turns
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "failed"
    assert "timeout" in (body["error_message"] or "").lower()
