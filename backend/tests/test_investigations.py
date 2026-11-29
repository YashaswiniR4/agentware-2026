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
    from app.database import get_connection

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO sim_threat_intel_ips
            (ip_address, reputation, threat_category, confidence, is_test_net, data_source, notes)
            VALUES (
                '203.0.113.88',
                'malicious',
                'secondary_spray_actor_sim',
                0.91,
                1,
                'simulated_test_net_seed',
                'Secondary simulated TEST-NET actor fixture for multi-target test.'
            );
            """
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO sim_sessions (session_id, username, source_ip, status, created_at)
            VALUES ('sess-dave-spray', 'dave', '203.0.113.88', 'active', '2026-11-28T09:44:50+00:00');
            """
        )
        for idx, ts in enumerate(
            [
                "2026-11-28T09:42:10+00:00",
                "2026-11-28T09:42:30+00:00",
                "2026-11-28T09:42:50+00:00",
                "2026-11-28T09:43:10+00:00",
            ],
            start=1,
        ):
            conn.execute(
                """
                INSERT OR REPLACE INTO sim_telemetry_logs
                (log_id, event_time, username, source_ip, action, outcome, resource, details)
                VALUES (?, ?, 'dave', '203.0.113.88', 'sso_login', 'failure', 'sso-gateway', 'Secondary burst attempt');
                """,
                (f"log-sec-burst-{idx}", ts),
            )
        conn.execute(
            """
            INSERT OR REPLACE INTO sim_telemetry_logs
            (log_id, event_time, username, source_ip, action, outcome, resource, details)
            VALUES (
                'log-sec-success-5',
                '2026-11-28T09:44:45+00:00',
                'dave',
                '203.0.113.88',
                'sso_login',
                'success',
                'sso-gateway',
                'Secondary login succeeded after failures'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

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
                    decision_summary="Inspecting primary and secondary intel and logs.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": "203.0.113.88"}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": "dave"}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": "dave", "source_ip": "203.0.113.88"},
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
                    decision_summary="Containing corroborated secondary IP and compromised user.",
                    tool_calls=[
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.88", "reason": "Corroborated secondary attacker IP"},
                        ),
                        PlannedToolCall(
                            "revoke_user_sessions",
                            {"username": "dave", "reason": "Compromised secondary user session"},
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

    assert actions_by_tool["revoke_user_sessions"]["target_entity"] == "dave"
    assert actions_by_tool["revoke_user_sessions"]["status"] == "verified"
    assert actions_by_tool["revoke_user_sessions"]["verification"]["verified_username"] == "dave"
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


def test_p0_evidence_bound_containment_blocks_collateral_invented_ips_and_legit_sessions(
    integration_client: TestClient,
) -> None:
    """Reproduce inv-8d1f73a3ddd2 failure pattern and confirm policy denies collateral, invented, and VPN revocations."""
    from app.database import get_connection

    conn = get_connection()
    try:
        # Insert an isolated single failed attempt from 198.51.100.200 inside Bob's 5m window
        # to verify that even temporally adjacent collateral IPs do not trigger autonomous blocks.
        conn.execute(
            """
            INSERT OR REPLACE INTO sim_telemetry_logs
            (log_id, event_time, username, source_ip, action, outcome, resource, details)
            VALUES (
                'log-collateral-adj',
                '2026-11-28T09:29:10+00:00',
                'bob',
                '198.51.100.200',
                'sso_login',
                'failure',
                'sso-gateway',
                'Isolated failed SSO login during brute-force window.'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    class _OverreachingReasoner:
        mode_name = "fake_overreaching_p0"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Collecting intel for brute-force event and secondary IP.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": "198.51.100.200"}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": event.username, "source_ip": event.source_ip, "window_minutes": 60},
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
                    decision_summary="Attempting justified block, collateral block, invented block, and session revocation.",
                    tool_calls=[
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.77", "reason": "Direct brute-force scanner"},
                        ),
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "198.51.100.200", "reason": "Appeared in collateral telemetry"},
                        ),
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.254", "reason": "Hallucinated IP"},
                        ),
                        PlannedToolCall(
                            "revoke_user_sessions",
                            {"username": "bob", "reason": "Failed logins observed"},
                        ),
                    ],
                )
            return ReasonerTurnOutput(
                decision_summary="Completed investigation with enforced policy bounds.",
                final_assessment=FinalAssessment(
                    executive_summary="Blocked verified malicious source IP 203.0.113.77 only.",
                    threat_assessment="Unsupported collateral/invented IPs and VPN revocation were blocked by backend policy.",
                    recommendations=["Keep 203.0.113.77 blocked and leave bob VPN session intact."],
                ),
            )

    app.dependency_overrides[get_reasoner] = lambda: _OverreachingReasoner()
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == "completed"
    assert body["threat_score"] == 85

    actions_by_target = {(a["tool_name"], a["target_entity"]): a for a in body["actions"]}
    assert actions_by_target[("block_source_ip", "203.0.113.77")]["status"] == "verified"
    assert actions_by_target[("block_source_ip", "198.51.100.200")]["status"] == "denied"
    assert actions_by_target[("block_source_ip", "203.0.113.254")]["status"] == "denied"
    assert actions_by_target[("revoke_user_sessions", "bob")]["status"] == "denied"

    state = integration_client.get("/api/environment/state").json()
    blocked_ips = {
        r["ip_address"]
        for r in state["firewall_rules"]
        if r["action"] == "block" and r["active"] == 1
    }
    assert "203.0.113.77" in blocked_ips
    assert "198.51.100.200" not in blocked_ips
    assert "203.0.113.254" not in blocked_ips

    bob_sess = next(s for s in state["sessions"] if s["session_id"] == "sess-bob-office")
    assert bob_sess["status"] == "active"


def test_p0_spray_scenario_protects_uncompromised_bob_session(
    integration_client: TestClient,
) -> None:
    """In Scenario 3, carol (compromised) can be revoked while uncompromised bob cannot."""

    class _MixedSpraySessionReasoner:
        mode_name = "fake_spray_bob_guard"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Inspecting spray scenario.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": "carol"}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": "bob"}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": "carol", "source_ip": event.source_ip},
                        ),
                    ],
                )
            seen = {
                str(r["name"])
                for h in history
                if h.get("role") == "tool_responses"
                for r in h.get("responses", [])  # type: ignore[union-attr]
            }
            if "revoke_user_sessions" not in seen:
                return ReasonerTurnOutput(
                    decision_summary="Trying session revocation for both carol and bob.",
                    tool_calls=[
                        PlannedToolCall("revoke_user_sessions", {"username": "carol", "reason": "Compromised spray login"}),
                        PlannedToolCall("revoke_user_sessions", {"username": "bob", "reason": "Spray target without success"}),
                    ],
                )
            return ReasonerTurnOutput(
                decision_summary="Finished.",
                final_assessment=FinalAssessment(
                    executive_summary="Only compromised carol session revoked.",
                    threat_assessment="Bob had failures only and was protected.",
                    recommendations=["Keep monitoring."],
                ),
            )

    app.dependency_overrides[get_reasoner] = lambda: _MixedSpraySessionReasoner()
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-spray-003"},
    )
    assert resp.status_code == 201
    body = resp.json()
    by_user = {a["target_entity"]: a for a in body["actions"]}
    assert by_user["carol"]["status"] == "verified"
    assert by_user["bob"]["status"] == "denied"

    state = integration_client.get("/api/environment/state").json()
    bob_sess = next(s for s in state["sessions"] if s["session_id"] == "sess-bob-office")
    carol_sess = next(s for s in state["sessions"] if s["session_id"] == "sess-carol-spray")
    assert bob_sess["status"] == "active"
    assert carol_sess["status"] == "revoked"


def test_reliability_iteration_budget_exhaustion_produces_safe_incomplete_report_and_preserves_unverified_actions(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exhausting AGENT_MAX_ITERATIONS must generate an incomplete report without claiming unverified containment."""

    class _ExhaustAfterActionReasoner:
        mode_name = "fake_iter_exhaust"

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
            # Iteration 2 executes block_source_ip without verifying or finalizing; limit=2 cuts off turn 3
            return ReasonerTurnOutput(
                decision_summary="Executing block without finishing.",
                tool_calls=[
                    PlannedToolCall(
                        "block_source_ip",
                        {"ip_address": "203.0.113.77", "reason": "Brute force scanner"},
                    )
                ],
            )

    monkeypatch.setenv("AGENT_MAX_ITERATIONS", "2")
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "12")
    app.dependency_overrides[get_reasoner] = lambda: _ExhaustAfterActionReasoner()

    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()

    # Never claims completion or invented confidence
    assert body["status"] == "failed"
    assert body["verdict"] == "inconclusive"
    assert body["confidence"] is None
    assert body["threat_score"] == 85
    assert body["completed_at"] is not None
    assert "max iteration limit (2)" in (body["error_message"] or "").lower()

    # Preserves previously executed action as unverified ('executed', NOT 'verified')
    assert len(body["actions"]) == 1
    act = body["actions"][0]
    assert act["tool_name"] == "block_source_ip"
    assert act["target_entity"] == "203.0.113.77"
    assert act["status"] == "executed"
    assert act["verification"] is None

    # Incomplete deterministic report is persisted and retrievable
    report = body["report"]
    assert report is not None
    assert report["verdict"] == "inconclusive"
    assert report["threat_score"] == 85
    assert len(report["observed_facts"]["actions_taken"]) == 1
    assert report["observed_facts"]["verification_results"] == []
    assert "incomplete" in report["ai_interpretation"]["executive_summary"].lower()
    assert "Completion Status:** `incomplete`" in report["markdown_report"]
    assert "UNVERIFIED" in report["markdown_report"]
    assert "Unresolved & Incomplete Findings" in report["markdown_report"]
    assert any("incomplete" in note.lower() for note in report["uncertainty_notes"])

    fetched_report = integration_client.get(
        f"/api/investigations/{body['investigation_id']}/report"
    )
    assert fetched_report.status_code == 200
    assert fetched_report.json()["report_id"] == report["report_id"]


def test_reliability_tool_budget_exhaustion_preserves_executed_actions_and_report(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exhausting AGENT_MAX_TOOL_CALLS enforces strict budget while still persisting an incomplete report."""

    class _ExceedToolBudgetReasoner:
        mode_name = "fake_tool_budget_exhaust"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Running 3 intel calls then 2 containment calls exceeding budget=4.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": event.username, "source_ip": event.source_ip},
                        ),
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.77", "reason": "Brute force burst"},
                        ),
                        PlannedToolCall(
                            "verify_containment_state",
                            {"ip_address": "203.0.113.77"},
                        ),
                    ],
                )
            return ReasonerTurnOutput(decision_summary="Unreachable")

    monkeypatch.setenv("AGENT_MAX_ITERATIONS", "8")
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "4")
    app.dependency_overrides[get_reasoner] = lambda: _ExceedToolBudgetReasoner()

    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()

    assert body["status"] == "failed"
    assert body["verdict"] == "inconclusive"
    assert body["confidence"] is None
    assert body["tool_call_count"] == 4
    assert "tool call budget exceeded (4)" in (body["error_message"] or "").lower()
    assert len(body["evidence_items"]) >= 3
    assert len(body["actions"]) == 1
    assert body["actions"][0]["status"] == "executed"
    assert body["report"] is not None
    assert body["report"]["observed_facts"]["verification_results"] == []


def test_reliability_duplicate_tool_calls_do_not_reexecute_actions(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Repeating identical read-only lookups or simulated actions must not execute the same action twice."""
    from app.agent.tools.registry import ToolRegistry

    exec_counts: dict[str, int] = {}
    real_execute = ToolRegistry.execute_validated

    def _counting_execute(self, spec, validated_args, ctx, *, allow_simulated_action=False):  # type: ignore[no-untyped-def]
        exec_counts[spec.name] = exec_counts.get(spec.name, 0) + 1
        return real_execute(
            self,
            spec,
            validated_args,
            ctx,
            allow_simulated_action=allow_simulated_action,
        )

    monkeypatch.setattr(ToolRegistry, "execute_validated", _counting_execute)

    seen_responses: list[dict[str, object]] = []

    class _RepeatingReasoner:
        mode_name = "fake_duplicate_caller"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            for h in history:
                if h.get("role") == "tool_responses":
                    seen_responses.extend(h["responses"])  # type: ignore[arg-type]

            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Turn 1: intel lookups including a duplicate call.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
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
                    decision_summary="Turn 2: repeating block_source_ip twice with different reasons.",
                    tool_calls=[
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.77", "reason": "First block request"},
                        ),
                        PlannedToolCall(
                            "block_source_ip",
                            {"ip_address": "203.0.113.77", "reason": "Repeated block request"},
                        ),
                    ],
                )
            if len(history) == 4:
                return ReasonerTurnOutput(
                    decision_summary="Turn 3: verify once.",
                    tool_calls=[
                        PlannedToolCall("verify_containment_state", {"ip_address": "203.0.113.77"}),
                    ],
                )
            return ReasonerTurnOutput(
                decision_summary="Concluded normally after avoiding duplicate execution.",
                final_assessment=FinalAssessment(
                    executive_summary="Blocked 203.0.113.77 once and verified.",
                    threat_assessment="Duplicate requests deduplicated safely.",
                    recommendations=["Maintain block rule."],
                ),
            )

    app.dependency_overrides[get_reasoner] = lambda: _RepeatingReasoner()
    resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-burst-002"},
    )
    assert resp.status_code == 201
    body = resp.json()

    assert body["status"] == "completed"
    assert body["verdict"] == "confirmed_threat_contained"
    assert exec_counts["lookup_ip_reputation"] == 1
    assert exec_counts["block_source_ip"] == 1
    assert len(body["actions"]) == 1
    assert body["actions"][0]["status"] == "verified"
    assert any(
        r["response"].get("duplicate_skipped") is True  # type: ignore[attr-defined]
        for r in seen_responses
    )


def test_p1_budget_exhausted_pending_approval_approve_preserves_failed_state_and_queue_consistency(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Approving a pending action after budget exhaustion preserves failed/inconclusive state and syncs Approval Queue."""

    class _ExhaustWithActionAndApprovalReasoner:
        mode_name = "fake_iter_exhaust_pending_approve"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            if not history:
                return ReasonerTurnOutput(
                    decision_summary="Collecting privileged compromise intel.",
                    tool_calls=[
                        PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                        PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                        PlannedToolCall(
                            "inspect_auth_and_host_logs",
                            {"username": event.username, "source_ip": event.source_ip},
                        ),
                    ],
                )
            # Iteration 2 runs autonomous IP block (left unverified when budget hits) + queues approval
            return ReasonerTurnOutput(
                decision_summary="Executing IP block and requesting account suspension before exhausting budget.",
                tool_calls=[
                    PlannedToolCall(
                        "block_source_ip",
                        {"ip_address": "203.0.113.99", "reason": "Confirmed intrusion actor"},
                    ),
                    PlannedToolCall(
                        "suspend_user_account",
                        {"username": "secadmin", "reason": "Privileged account compromised"},
                    ),
                ],
            )

    monkeypatch.setenv("AGENT_MAX_ITERATIONS", "2")
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "12")
    app.dependency_overrides[get_reasoner] = lambda: _ExhaustWithActionAndApprovalReasoner()

    inv_resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    )
    assert inv_resp.status_code == 201
    initial = inv_resp.json()

    assert initial["status"] == "failed"
    assert initial["verdict"] == "inconclusive"
    assert initial["confidence"] is None
    assert initial["completed_at"] is not None
    orig_error = initial["error_message"]
    orig_completed_at = initial["completed_at"]
    assert "max iteration limit (2)" in (orig_error or "").lower()

    initial_report = initial["report"]
    assert initial_report is not None
    orig_report_id = initial_report["report_id"]
    orig_ai = initial_report["ai_interpretation"]
    orig_uncertainties = initial_report["uncertainty_notes"]
    assert any("incomplete" in note.lower() for note in orig_uncertainties)

    actions_by_tool = {a["tool_name"]: a for a in initial["actions"]}
    block_act = actions_by_tool["block_source_ip"]
    suspend_act = actions_by_tool["suspend_user_account"]
    assert block_act["status"] == "executed"
    assert block_act["verification"] is None
    assert suspend_act["status"] == "pending_approval"

    # Approval Queue filter must include failed investigations that still have pending actions
    queue_before = integration_client.get(
        "/api/investigations",
        params={"has_pending_approval": "true"},
    )
    assert queue_before.status_code == 200
    assert queue_before.json()["total"] == 1
    assert queue_before.json()["investigations"][0]["investigation_id"] == initial["investigation_id"]

    # Operator auth & Emergency Stop still enforced on pending actions of budget-exhausted runs
    unauth = integration_client.post(
        f"/api/investigations/{initial['investigation_id']}/actions/{suspend_act['action_id']}/approve",
        json={"reviewer": "soc-lead", "decision_reason": "No key"},
    )
    assert unauth.status_code == 401

    integration_client.post(
        "/api/safety/emergency-stop",
        headers=OPERATOR_HEADERS,
        json={"enabled": True, "updated_by": "cmdr", "reason": "Hold actions"},
    )
    stopped = integration_client.post(
        f"/api/investigations/{initial['investigation_id']}/actions/{suspend_act['action_id']}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Blocked by freeze"},
    )
    assert stopped.status_code == 409

    integration_client.post(
        "/api/safety/emergency-stop",
        headers=OPERATOR_HEADERS,
        json={"enabled": False, "updated_by": "cmdr", "reason": "Resume"},
    )

    # Approve pending action -> executes & verifies that action, while keeping investigation failed/inconclusive
    approved = integration_client.post(
        f"/api/investigations/{initial['investigation_id']}/actions/{suspend_act['action_id']}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Confirmed admin compromise requires suspension."},
    )
    assert approved.status_code == 200
    updated = approved.json()

    assert updated["status"] == "failed"
    assert updated["verdict"] == "inconclusive"
    assert updated["confidence"] is None
    assert updated["error_message"] == orig_error
    assert updated["completed_at"] == orig_completed_at

    # Duplicate approval rejected with 409 (no second execution)
    dup_approve = integration_client.post(
        f"/api/investigations/{initial['investigation_id']}/actions/{suspend_act['action_id']}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Retry click"},
    )
    assert dup_approve.status_code == 409

    updated_actions = {a["tool_name"]: a for a in updated["actions"]}
    assert updated_actions["suspend_user_account"]["status"] == "verified"
    assert updated_actions["suspend_user_account"]["reviewer"] == "soc-lead"
    assert updated_actions["suspend_user_account"]["verification"]["user_suspended"] is True
    # Pre-budget unverified action must stay 'executed' (NOT retroactively verified)
    assert updated_actions["block_source_ip"]["status"] == "executed"
    assert updated_actions["block_source_ip"]["verification"] is None

    # Report preserves incomplete framing & AI interpretation while reflecting verified + unverified actions accurately
    updated_report = updated["report"]
    assert updated_report is not None
    assert updated_report["report_id"] == orig_report_id
    assert updated_report["verdict"] == "inconclusive"
    assert updated_report["ai_interpretation"] == orig_ai
    assert any(orig_error in note for note in updated_report["uncertainty_notes"])
    assert not any(
        "awaiting human operator approval" in note.lower()
        for note in updated_report["uncertainty_notes"]
    )
    verified_tools = {v["tool_name"] for v in updated_report["observed_facts"]["verification_results"]}
    assert verified_tools == {"suspend_user_account"}
    assert "Completion Status:** `incomplete`" in updated_report["markdown_report"]
    assert "INCOMPLETE" in updated_report["markdown_report"]
    assert "UNVERIFIED" in updated_report["markdown_report"]
    assert f"Verified action `{suspend_act['action_id']}`" in updated_report["markdown_report"]

    # Approval Queue now has 0 pending investigations, matching Investigation Detail
    queue_after = integration_client.get(
        "/api/investigations",
        params={"has_pending_approval": "true"},
    )
    assert queue_after.status_code == 200
    assert queue_after.json()["total"] == 0

    state = integration_client.get("/api/environment/state").json()
    secadmin = next(u for u in state["users"] if u["username"] == "secadmin")
    assert secadmin["is_suspended"] == 1


def test_p1_budget_exhausted_pending_approval_reject_and_replay_policy_enforcement(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejecting or failing replay policy on a budget-exhausted run preserves failed/inconclusive state."""
    from app.database import get_connection

    class _ToolBudgetExhaustWithApprovalReasoner:
        mode_name = "fake_tool_exhaust_pending_reject"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            return ReasonerTurnOutput(
                decision_summary="Running 3 intel calls + suspension request + extra call exceeding budget=4.",
                tool_calls=[
                    PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                    PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                    PlannedToolCall(
                        "inspect_auth_and_host_logs",
                        {"username": event.username, "source_ip": event.source_ip},
                    ),
                    PlannedToolCall(
                        "suspend_user_account",
                        {"username": "secadmin", "reason": "Suspected admin compromise"},
                    ),
                    PlannedToolCall("verify_containment_state", {"username": "secadmin"}),
                ],
            )

    monkeypatch.setenv("AGENT_MAX_ITERATIONS", "8")
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "4")
    app.dependency_overrides[get_reasoner] = lambda: _ToolBudgetExhaustWithApprovalReasoner()

    inv_resp = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    )
    assert inv_resp.status_code == 201
    initial = inv_resp.json()
    assert initial["status"] == "failed"
    assert initial["verdict"] == "inconclusive"
    assert initial["confidence"] is None
    orig_error = initial["error_message"]
    orig_completed_at = initial["completed_at"]
    assert "tool call budget exceeded (4)" in (orig_error or "").lower()
    action_id = initial["actions"][0]["action_id"]
    assert initial["actions"][0]["status"] == "pending_approval"
    orig_ai = initial["report"]["ai_interpretation"]

    # Listed in Approval Queue before rejection
    queue_before = integration_client.get(
        "/api/investigations",
        params={"has_pending_approval": "true"},
    ).json()
    assert any(i["investigation_id"] == initial["investigation_id"] for i in queue_before["investigations"])

    # Reject pending action -> preserves failed/inconclusive and incomplete report
    rejected = integration_client.post(
        f"/api/investigations/{initial['investigation_id']}/actions/{action_id}/reject",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Verified scheduled change window."},
    )
    assert rejected.status_code == 200
    after_reject = rejected.json()
    assert after_reject["status"] == "failed"
    assert after_reject["verdict"] == "inconclusive"
    assert after_reject["confidence"] is None
    assert after_reject["error_message"] == orig_error
    assert after_reject["completed_at"] == orig_completed_at
    assert after_reject["actions"][0]["status"] == "rejected"
    assert after_reject["actions"][0]["reviewer"] == "soc-lead"
    assert after_reject["report"]["ai_interpretation"] == orig_ai
    assert after_reject["report"]["observed_facts"]["verification_results"] == []
    assert "Completion Status:** `incomplete`" in after_reject["report"]["markdown_report"]
    assert "outcome=rejected" in after_reject["report"]["markdown_report"]

    queue_after = integration_client.get(
        "/api/investigations",
        params={"has_pending_approval": "true"},
    ).json()
    assert not any(i["investigation_id"] == initial["investigation_id"] for i in queue_after["investigations"])

    state = integration_client.get("/api/environment/state").json()
    secadmin = next(u for u in state["users"] if u["username"] == "secadmin")
    assert secadmin["is_suspended"] == 0

    # Second budget-exhausted case: verify approval replay still enforces protected-account policy check
    second = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    ).json()
    second_act_id = second["actions"][0]["action_id"]
    conn = get_connection()
    try:
        conn.execute("UPDATE sim_users SET is_protected = 1 WHERE username = 'secadmin';")
        conn.commit()
    finally:
        conn.close()

    replay_denied = integration_client.post(
        f"/api/investigations/{second['investigation_id']}/actions/{second_act_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Should fail protected replay policy"},
    )
    assert replay_denied.status_code == 409
    assert "protected" in replay_denied.json()["detail"].lower()

    after_denied = integration_client.get(
        f"/api/investigations/{second['investigation_id']}"
    ).json()
    assert after_denied["status"] == "failed"
    assert after_denied["verdict"] == "inconclusive"
    assert after_denied["actions"][0]["status"] == "denied"
    assert after_denied["report"]["verdict"] == "inconclusive"
    assert after_denied["report"]["observed_facts"]["actions_taken"][0]["status"] == "denied"
    assert after_denied["report"]["observed_facts"]["verification_results"] == []
    assert "Completion Status:** `incomplete`" in after_denied["report"]["markdown_report"]
    assert "outcome=denied" in after_denied["report"]["markdown_report"]


def test_p1_approval_replay_policy_denial_and_execution_failure_sync_report_snapshots(
    integration_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify HTTP 409 policy denial and HTTP 500 execution failure keep action_requests and incident_reports aligned."""
    from app.agent.tools.registry import ToolRegistry, ToolResult
    from app.database import get_connection

    # 1. Normal awaiting_approval -> P0 evidence/policy denial at replay (HTTP 409) updates report snapshot
    normal_inv = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    ).json()
    assert normal_inv["status"] == "awaiting_approval"
    normal_act_id = normal_inv["actions"][0]["action_id"]
    orig_normal_report_id = normal_inv["report"]["report_id"]

    # Remove scoped evidence so P0 evidence check denies replay on approval (no re-execution)
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM evidence_items WHERE investigation_id = ?;",
            (normal_inv["investigation_id"],),
        )
        conn.commit()
    finally:
        conn.close()

    exec_calls: list[str] = []
    real_execute = ToolRegistry.execute_validated

    def _tracking_execute(self, spec, validated_args, ctx, *, allow_simulated_action=False):  # type: ignore[no-untyped-def]
        exec_calls.append(spec.name)
        return real_execute(
            self,
            spec,
            validated_args,
            ctx,
            allow_simulated_action=allow_simulated_action,
        )

    monkeypatch.setattr(ToolRegistry, "execute_validated", _tracking_execute)

    denied_resp = integration_client.post(
        f"/api/investigations/{normal_inv['investigation_id']}/actions/{normal_act_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Approval without scoped evidence"},
    )
    assert denied_resp.status_code == 409
    assert "no investigation evidence" in denied_resp.json()["detail"].lower()
    assert exec_calls == []

    denied_detail = integration_client.get(
        f"/api/investigations/{normal_inv['investigation_id']}"
    ).json()
    assert denied_detail["status"] == "completed"
    assert denied_detail["verdict"] != "confirmed_threat_contained"
    assert denied_detail["actions"][0]["status"] == "denied"

    denied_report = integration_client.get(
        f"/api/investigations/{normal_inv['investigation_id']}/report"
    ).json()
    assert denied_report["report_id"] == orig_normal_report_id
    assert denied_report["verdict"] != "confirmed_threat_contained"
    assert denied_report["observed_facts"]["actions_taken"][0]["status"] == "denied"
    assert denied_report["observed_facts"]["verification_results"] == []
    assert "outcome=denied" in denied_report["markdown_report"]
    assert "Blocked/Failed Action" in denied_report["markdown_report"]

    # Subsequent retry rejected with 409 and never executes action
    assert (
        integration_client.post(
            f"/api/investigations/{normal_inv['investigation_id']}/actions/{normal_act_id}/approve",
            headers=OPERATOR_HEADERS,
            json={"reviewer": "soc-lead", "decision_reason": "Retry after denial"},
        ).status_code
        == 409
    )
    assert exec_calls == []

    # 2. Budget-exhausted investigation -> simulated execution failure (HTTP 500) preserves failed/inconclusive & syncs report
    class _ToolExhaustForFailureReasoner:
        mode_name = "fake_tool_exhaust_exec_fail"

        def next_turn(
            self,
            *,
            event: SecurityEventResponse,
            tool_declarations: list[dict[str, object]],
            history: list[dict[str, object]],
        ) -> ReasonerTurnOutput:
            return ReasonerTurnOutput(
                decision_summary="Collecting intel and requesting suspension within budget=4 before extra call.",
                tool_calls=[
                    PlannedToolCall("lookup_ip_reputation", {"ip_address": event.source_ip}),
                    PlannedToolCall("get_user_profile_and_sessions", {"username": event.username}),
                    PlannedToolCall(
                        "inspect_auth_and_host_logs",
                        {"username": event.username, "source_ip": event.source_ip},
                    ),
                    PlannedToolCall(
                        "suspend_user_account",
                        {"username": "secadmin", "reason": "Suspected admin compromise"},
                    ),
                    PlannedToolCall("verify_containment_state", {"username": "secadmin"}),
                ],
            )

    monkeypatch.setenv("AGENT_MAX_ITERATIONS", "8")
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "4")
    app.dependency_overrides[get_reasoner] = lambda: _ToolExhaustForFailureReasoner()

    exhausted_inv = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    ).json()
    assert exhausted_inv["status"] == "failed"
    assert exhausted_inv["verdict"] == "inconclusive"
    orig_err = exhausted_inv["error_message"]
    orig_completed_at = exhausted_inv["completed_at"]
    orig_report_id = exhausted_inv["report"]["report_id"]
    orig_ai = exhausted_inv["report"]["ai_interpretation"]
    exhausted_act_id = exhausted_inv["actions"][0]["action_id"]

    fail_calls: list[str] = []

    def _failing_execute(self, spec, validated_args, ctx, *, allow_simulated_action=False):  # type: ignore[no-untyped-def]
        fail_calls.append(spec.name)
        if spec.name == "suspend_user_account":
            return ToolResult(
                success=False,
                tool_name=spec.name,
                error="Simulated IAM store write failure",
            )
        return real_execute(
            self,
            spec,
            validated_args,
            ctx,
            allow_simulated_action=allow_simulated_action,
        )

    monkeypatch.setattr(ToolRegistry, "execute_validated", _failing_execute)

    fail_resp = integration_client.post(
        f"/api/investigations/{exhausted_inv['investigation_id']}/actions/{exhausted_act_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Execute suspension"},
    )
    assert fail_resp.status_code == 500
    assert "Simulated IAM store write failure" in fail_resp.json()["detail"]
    # Action executed once; never re-executed or verified during report regeneration
    assert fail_calls == ["suspend_user_account"]

    after_fail = integration_client.get(
        f"/api/investigations/{exhausted_inv['investigation_id']}"
    ).json()
    assert after_fail["status"] == "failed"
    assert after_fail["verdict"] == "inconclusive"
    assert after_fail["confidence"] is None
    assert after_fail["error_message"] == orig_err
    assert after_fail["completed_at"] == orig_completed_at
    assert after_fail["actions"][0]["status"] == "failed"
    assert after_fail["actions"][0]["verification"] is None

    fail_report = integration_client.get(
        f"/api/investigations/{exhausted_inv['investigation_id']}/report"
    ).json()
    assert fail_report["report_id"] == orig_report_id
    assert fail_report["verdict"] == "inconclusive"
    assert fail_report["ai_interpretation"] == orig_ai
    assert fail_report["observed_facts"]["actions_taken"][0]["status"] == "failed"
    assert fail_report["observed_facts"]["verification_results"] == []
    assert "Completion Status:** `incomplete`" in fail_report["markdown_report"]
    assert "outcome=failed [execution unsuccessful]" in fail_report["markdown_report"]
    assert "Blocked/Failed Action" in fail_report["markdown_report"]
    assert fail_calls == ["suspend_user_account"]

    # Retry approve returns 409 without re-executing
    assert (
        integration_client.post(
            f"/api/investigations/{exhausted_inv['investigation_id']}/actions/{exhausted_act_id}/approve",
            headers=OPERATOR_HEADERS,
            json={"reviewer": "soc-lead", "decision_reason": "Retry after failure"},
        ).status_code
        == 409
    )
    assert fail_calls == ["suspend_user_account"]

    # Normal awaiting_approval -> simulated execution failure (HTTP 500) also keeps action & report synchronized
    monkeypatch.setattr(ToolRegistry, "execute_validated", real_execute)
    monkeypatch.setenv("AGENT_MAX_TOOL_CALLS", "12")
    app.dependency_overrides[get_reasoner] = lambda: StatefulScenarioReasoner()
    normal_fail_inv = integration_client.post(
        "/api/investigations",
        json={"event_id": "evt-scenario-priv-004"},
    ).json()
    normal_fail_act_id = normal_fail_inv["actions"][0]["action_id"]

    fail_calls.clear()
    monkeypatch.setattr(ToolRegistry, "execute_validated", _failing_execute)
    normal_fail_resp = integration_client.post(
        f"/api/investigations/{normal_fail_inv['investigation_id']}/actions/{normal_fail_act_id}/approve",
        headers=OPERATOR_HEADERS,
        json={"reviewer": "soc-lead", "decision_reason": "Normal action execution failure"},
    )
    assert normal_fail_resp.status_code == 500
    assert fail_calls == ["suspend_user_account"]

    normal_fail_detail = integration_client.get(
        f"/api/investigations/{normal_fail_inv['investigation_id']}"
    ).json()
    assert normal_fail_detail["status"] == "completed"
    assert normal_fail_detail["verdict"] != "confirmed_threat_contained"
    assert normal_fail_detail["actions"][0]["status"] == "failed"
    assert normal_fail_detail["report"]["observed_facts"]["actions_taken"][0]["status"] == "failed"
    assert normal_fail_detail["report"]["observed_facts"]["verification_results"] == []
    assert "outcome=failed [execution unsuccessful]" in normal_fail_detail["report"]["markdown_report"]
