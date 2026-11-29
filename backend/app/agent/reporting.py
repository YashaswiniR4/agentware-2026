"""Auditable incident report builder separating observed facts from AI interpretation."""

import uuid
from datetime import datetime, timezone

from app.agent.llm_client import FinalAssessment
from app.models import (
    ActionRequestResponse,
    ActionStatus,
    AIInterpretationSection,
    EvidenceItemResponse,
    IncidentReportResponse,
    InvestigationVerdict,
    ObservedFactsSection,
    ScoreBreakdown,
    SecurityEventResponse,
)


def _format_action_line(action: ActionRequestResponse) -> str:
    """Render an unambiguous action summary distinguishing verified vs unverified states."""
    if action.status == ActionStatus.VERIFIED:
        status_note = "verified (target verification confirmed)"
    elif action.status == ActionStatus.EXECUTED:
        status_note = (
            "executed [UNVERIFIED — target verification not completed; NOT confirmed successful]"
        )
    elif action.status == ActionStatus.PENDING_APPROVAL:
        status_note = "pending_approval [awaiting human operator sign-off]"
    elif action.status == ActionStatus.DENIED:
        status_note = f"denied [blocked by policy: {action.policy_reason}]"
    elif action.status == ActionStatus.REJECTED:
        status_note = "rejected [declined by human operator]"
    elif action.status == ActionStatus.FAILED:
        status_note = "failed [execution unsuccessful]"
    else:
        status_note = action.status.value

    return (
        f"- `{action.action_id}` `{action.tool_name}` on `{action.target_entity}` -> "
        f"policy=`{action.policy_decision.value}`, outcome={status_note}"
    )


def build_incident_report(
    *,
    investigation_id: str,
    event: SecurityEventResponse,
    evidence_items: list[EvidenceItemResponse],
    score_breakdown: ScoreBreakdown,
    verdict: InvestigationVerdict,
    confidence: float,
    uncertainty_notes: list[str],
    actions: list[ActionRequestResponse],
    reasoner_mode: str,
    final_assessment: FinalAssessment,
    existing_report_id: str | None = None,
    incomplete_reason: str | None = None,
) -> IncidentReportResponse:
    """Assemble a structured + Markdown incident report preserving fact/AI separation."""
    report_id = existing_report_id or f"rep-{uuid.uuid4().hex[:12]}"
    generated_at = datetime.now(timezone.utc)

    # Strictly include only actions that actually have persisted verification read-back evidence.
    verifications = [
        {
            "action_id": a.action_id,
            "tool_name": a.tool_name,
            "target_entity": a.target_entity,
            "status": a.status.value,
            "verification": a.verification,
        }
        for a in actions
        if a.status == ActionStatus.VERIFIED and a.verification is not None
    ]

    observed_facts = ObservedFactsSection(
        event=event,
        evidence_items=evidence_items,
        score_breakdown=score_breakdown,
        actions_taken=actions,
        verification_results=verifications,
    )
    ai_interpretation = AIInterpretationSection(
        reasoner_mode=reasoner_mode,
        executive_summary=final_assessment.executive_summary,
        threat_assessment=final_assessment.threat_assessment,
        recommendations=final_assessment.recommendations,
    )

    factor_lines = [
        f"- `{f.rule_id}` ({f.points:+d}): {f.description} [refs: {', '.join(f.evidence_refs) or 'none'}]"
        for f in score_breakdown.factors
    ] or ["- None"]

    evidence_lines = [
        f"- `{e.evidence_id}` (`{e.source_tool}`, `{e.classification.value}`): {e.structured_finding}"
        for e in evidence_items
    ] or ["- No evidence collected."]

    action_lines = [_format_action_line(a) for a in actions] or [
        "- No response actions requested."
    ]

    confirmed_findings: list[str] = [
        f"- Collected {len(evidence_items)} deduplicated evidence record(s) linked to event `{event.event_id}`.",
        *[
            f"- Verified action `{a.action_id}`: `{a.tool_name}` on `{a.target_entity}` confirmed in SQLite read-back."
            for a in actions
            if a.status == ActionStatus.VERIFIED
        ],
    ]
    unresolved_findings: list[str] = []
    if incomplete_reason:
        unresolved_findings.append(
            f"- **AI Finalization Incomplete:** {incomplete_reason} (no finalized AI assessment was produced)."
        )
    for act in actions:
        if act.status == ActionStatus.EXECUTED:
            unresolved_findings.append(
                f"- **Unverified Action `{act.action_id}`:** `{act.tool_name}` on `{act.target_entity}` "
                "executed before interruption, but target verification was NOT completed; do not treat as confirmed."
            )
        elif act.status == ActionStatus.PENDING_APPROVAL:
            unresolved_findings.append(
                f"- **Pending Operator Approval `{act.action_id}`:** `{act.tool_name}` on `{act.target_entity}` awaits manual review."
            )
        elif act.status in {ActionStatus.DENIED, ActionStatus.FAILED}:
            unresolved_findings.append(
                f"- **Blocked/Failed Action `{act.action_id}`:** `{act.tool_name}` on `{act.target_entity}` ended with status `{act.status.value}`."
            )
    if not unresolved_findings:
        unresolved_findings = ["- None"]

    uncertainty_lines = [f"- {note}" for note in uncertainty_notes] or ["- None"]
    rec_lines = [f"- {rec}" for rec in ai_interpretation.recommendations] or ["- None"]

    completion_line = (
        f"- **Completion Status:** `incomplete` (`{incomplete_reason}`)"
        if incomplete_reason
        else "- **Completion Status:** `finalized`"
    )
    confidence_line = (
        "- **Confidence:** Not established (investigation incomplete before AI finalization; report schema baseline `0.00`)"
        if incomplete_reason
        else f"- **Confidence:** `{confidence:.2f}`"
    )
    ai_section_heading = (
        f"## AI Interpretation (INCOMPLETE — Reasoner: `{reasoner_mode}` did not finalize)"
        if incomplete_reason
        else f"## AI Interpretation (Advisory Only — Reasoner: `{reasoner_mode}`)"
    )

    markdown_report = "\n".join(
        [
            f"# Incident Report `{report_id}`",
            f"- **Investigation ID:** `{investigation_id}`",
            f"- **Event ID:** `{event.event_id}`",
            completion_line,
            f"- **Deterministic Threat Score:** `{score_breakdown.final_score}/100`",
            f"- **Deterministic Verdict:** `{verdict.value}`",
            confidence_line,
            "",
            "## Observed Facts (Deterministic Telemetry & Audit Data)",
            f"- **Event:** `{event.event_type}` | severity=`{event.severity.value}` | user=`{event.username}` | ip=`{event.source_ip}`",
            "",
            "### Confirmed Findings",
            *confirmed_findings,
            "",
            "### Unresolved & Incomplete Findings",
            *unresolved_findings,
            "",
            "### Score Factor Breakdown",
            f"- Base severity (`{event.severity.value}`): `{score_breakdown.base_severity_points:+d}`",
            *factor_lines,
            "",
            "### Deduplicated Evidence Items",
            *evidence_lines,
            "",
            "### Simulated Actions & Verification",
            *action_lines,
            "",
            "## Confidence & Uncertainty",
            *uncertainty_lines,
            "",
            ai_section_heading,
            f"**Executive Summary:** {ai_interpretation.executive_summary}",
            "",
            f"**Threat Assessment:** {ai_interpretation.threat_assessment}",
            "",
            "### Recommendations",
            *rec_lines,
        ]
    )

    return IncidentReportResponse(
        report_id=report_id,
        investigation_id=investigation_id,
        event_id=event.event_id,
        threat_score=score_breakdown.final_score,
        verdict=verdict,
        confidence=confidence,
        uncertainty_notes=uncertainty_notes,
        observed_facts=observed_facts,
        ai_interpretation=ai_interpretation,
        markdown_report=markdown_report,
        generated_at=generated_at,
    )
