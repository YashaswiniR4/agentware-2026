"""API routes for autonomous investigations, approvals, reports, and safety controls."""

import logging
import sqlite3

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status

from app.agent.llm_client import (
    AgentReasoner,
    LLMConfigurationError,
    build_reasoner_from_env,
    redact_secrets_in_text,
)
from app.agent.orchestrator import process_action_decision, run_synchronous_investigation
from app.agent.policy import (
    get_emergency_stop_state,
    set_emergency_stop_state,
    verify_operator_key,
)
from app.database import (
    get_db,
    get_incident_report,
    get_investigation_detail,
    list_investigations,
)
from app.models import (
    ActionDecisionRequest,
    EmergencyStopRequest,
    EmergencyStopResponse,
    EnvironmentResetRequest,
    EnvironmentStateResponse,
    IncidentReportResponse,
    InvestigationCreateRequest,
    InvestigationListResponse,
    InvestigationResponse,
    InvestigationStatus,
    InvestigationVerdict,
)
from app.sim_seed import (
    SCENARIO_EVENTS,
    seed_scenario_security_events,
    seed_simulated_environment,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Investigations & Safety"])


def get_reasoner() -> AgentReasoner:
    """Dependency returning the configured LLM reasoner (overridable in tests)."""
    try:
        return build_reasoner_from_env()
    except LLMConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=redact_secrets_in_text(str(exc)),
        ) from exc


def require_operator(
    x_operator_key: str | None = Header(default=None, alias="X-Operator-Key"),
) -> None:
    """Dependency protecting sensitive approval, reset, and kill-switch endpoints."""
    verify_operator_key(x_operator_key)


@router.post(
    "/api/investigations",
    response_model=InvestigationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run a synchronous autonomous security investigation",
)
def start_investigation(
    payload: InvestigationCreateRequest,
    db: sqlite3.Connection = Depends(get_db),
    reasoner: AgentReasoner = Depends(get_reasoner),
) -> InvestigationResponse:
    """Execute a synchronous bounded investigation for an ingested security event."""
    return run_synchronous_investigation(
        db,
        event_id=payload.event_id,
        reasoner=reasoner,
    )


@router.get(
    "/api/investigations",
    response_model=InvestigationListResponse,
    status_code=status.HTTP_200_OK,
    summary="List investigations",
)
def get_investigations(
    status_filter: InvestigationStatus | None = Query(default=None, alias="status"),
    verdict_filter: InvestigationVerdict | None = Query(default=None, alias="verdict"),
    has_pending_approval: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: sqlite3.Connection = Depends(get_db),
) -> InvestigationListResponse:
    """List investigations ordered newest-first."""
    items, total = list_investigations(
        db,
        status_filter=status_filter,
        verdict_filter=verdict_filter,
        has_pending_approval=has_pending_approval,
        limit=limit,
        offset=offset,
    )
    return InvestigationListResponse(
        investigations=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/api/investigations/{investigation_id}",
    response_model=InvestigationResponse,
    status_code=status.HTTP_200_OK,
    summary="Get full investigation detail and audit trace",
)
def get_investigation(
    investigation_id: str,
    db: sqlite3.Connection = Depends(get_db),
) -> InvestigationResponse:
    """Retrieve an investigation's status, evidence, execution trace, actions, and report."""
    detail = get_investigation_detail(db, investigation_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    return detail


@router.get(
    "/api/investigations/{investigation_id}/report",
    response_model=IncidentReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve auditable incident report",
)
def get_investigation_report(
    investigation_id: str,
    db: sqlite3.Connection = Depends(get_db),
) -> IncidentReportResponse:
    """Return the structured and Markdown incident report for an investigation."""
    report = get_incident_report(db, investigation_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report for investigation '{investigation_id}' not found.",
        )
    return report


@router.post(
    "/api/investigations/{investigation_id}/actions/{action_id}/approve",
    response_model=InvestigationResponse,
    status_code=status.HTTP_200_OK,
    summary="Approve a pending high-impact simulated action",
    dependencies=[Depends(require_operator)],
)
def approve_action(
    investigation_id: str,
    action_id: str,
    payload: ActionDecisionRequest,
    db: sqlite3.Connection = Depends(get_db),
) -> InvestigationResponse:
    """Approve and execute a pending simulated containment action, then verify and finalize."""
    return process_action_decision(
        db,
        investigation_id=investigation_id,
        action_id=action_id,
        approve=True,
        reviewer=payload.reviewer,
        decision_reason=payload.decision_reason,
    )


@router.post(
    "/api/investigations/{investigation_id}/actions/{action_id}/reject",
    response_model=InvestigationResponse,
    status_code=status.HTTP_200_OK,
    summary="Reject a pending high-impact simulated action",
    dependencies=[Depends(require_operator)],
)
def reject_action(
    investigation_id: str,
    action_id: str,
    payload: ActionDecisionRequest,
    db: sqlite3.Connection = Depends(get_db),
) -> InvestigationResponse:
    """Reject a pending simulated action and finalize the investigation report."""
    return process_action_decision(
        db,
        investigation_id=investigation_id,
        action_id=action_id,
        approve=False,
        reviewer=payload.reviewer,
        decision_reason=payload.decision_reason,
    )


@router.get(
    "/api/environment/scenarios",
    status_code=status.HTTP_200_OK,
    summary="List reproducible seeded scenarios",
)
def list_scenarios() -> dict[str, object]:
    """Return the four reproducible demo/test scenario definitions."""
    return {"scenarios": SCENARIO_EVENTS}


@router.get(
    "/api/environment/state",
    response_model=EnvironmentStateResponse,
    status_code=status.HTTP_200_OK,
    summary="Inspect current simulated SOC environment state",
)
def get_environment_state(
    db: sqlite3.Connection = Depends(get_db),
) -> EnvironmentStateResponse:
    """Read current simulated users, sessions, firewall rules, threat intel, and safety controls."""
    users = [dict(r) for r in db.execute("SELECT * FROM sim_users ORDER BY username ASC;").fetchall()]
    sessions = [dict(r) for r in db.execute("SELECT * FROM sim_sessions ORDER BY created_at DESC;").fetchall()]
    firewall_rules = [dict(r) for r in db.execute("SELECT * FROM sim_firewall_rules ORDER BY created_at DESC;").fetchall()]
    threat_intel_ips = [dict(r) for r in db.execute("SELECT * FROM sim_threat_intel_ips ORDER BY ip_address ASC;").fetchall()]
    log_count = int(db.execute("SELECT COUNT(*) FROM sim_telemetry_logs;").fetchone()[0])

    return EnvironmentStateResponse(
        emergency_stop=get_emergency_stop_state(db),
        users=users,
        sessions=sessions,
        firewall_rules=firewall_rules,
        threat_intel_ips=threat_intel_ips,
        telemetry_log_count=log_count,
    )


@router.post(
    "/api/environment/reset",
    response_model=EnvironmentStateResponse,
    status_code=status.HTTP_200_OK,
    summary="Reset simulated SOC environment state",
    dependencies=[Depends(require_operator)],
)
def reset_environment(
    payload: EnvironmentResetRequest,
    db: sqlite3.Connection = Depends(get_db),
) -> EnvironmentStateResponse:
    """Reset simulated tables cleanly (requires operator key and confirm_reset=true)."""
    if not payload.confirm_reset:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation required: set confirm_reset=true to reset simulated state.",
        )

    seed_simulated_environment(db, force_reset=True)
    if payload.seed_scenario_events:
        seed_scenario_security_events(db)
    logger.info(
        "Simulated environment reset by '%s' (seed_scenario_events=%s): %s",
        redact_secrets_in_text(payload.requested_by),
        payload.seed_scenario_events,
        redact_secrets_in_text(payload.reason),
    )
    return get_environment_state(db)


@router.get(
    "/api/safety/emergency-stop",
    response_model=EmergencyStopResponse,
    status_code=status.HTTP_200_OK,
    summary="Check simulated-action emergency stop status",
)
def read_emergency_stop(
    db: sqlite3.Connection = Depends(get_db),
) -> EmergencyStopResponse:
    """Return whether the simulated-action emergency stop kill switch is enabled."""
    return get_emergency_stop_state(db)


@router.post(
    "/api/safety/emergency-stop",
    response_model=EmergencyStopResponse,
    status_code=status.HTTP_200_OK,
    summary="Enable or disable the simulated-action emergency stop",
    dependencies=[Depends(require_operator)],
)
def update_emergency_stop(
    payload: EmergencyStopRequest,
    db: sqlite3.Connection = Depends(get_db),
) -> EmergencyStopResponse:
    """Toggle the emergency stop flag preventing any new simulated actions."""
    safe_by = redact_secrets_in_text(payload.updated_by)
    safe_reason = redact_secrets_in_text(payload.reason)
    logger.warning(
        "Emergency stop set to %s by '%s': %s",
        payload.enabled,
        safe_by,
        safe_reason,
    )
    return set_emergency_stop_state(
        db,
        enabled=payload.enabled,
        updated_by=safe_by,
        reason=safe_reason,
    )
