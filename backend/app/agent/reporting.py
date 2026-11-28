"""Auditable incident report builder separating observed facts from AI interpretation."""

import uuid
from datetime import datetime, timezone

from app.agent.llm_client import FinalAssessment
from app.models import (
    ActionRequestResponse,
    AIInterpretationSection,
    EvidenceItemResponse,
    IncidentReportResponse,
    InvestigationVerdict,
    ObservedFactsSection,
    ScoreBreakdown,
    SecurityEventResponse,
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
) -> IncidentReportResponse:
    """Assemble a structured + Markdown incident report preserving fact/AI separation."""
    report_id = existing_report_id or f"rep-{uuid.uuid4().hex[:12]}"
    generated_at = datetime.now(timezone.utc)

    verifications = [
        {
            "action_id": a.action_id,
            "tool_name": a.tool_name,
            "target_entity": a.target_entity,
            "status": a.status.value,
            "verification": a.verification,
        }
        for a in actions
        if a.verification is not None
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

    action_lines = [
        f"- `{a.action_id}` `{a.tool_name}` on `{a.target_entity}` -> policy=`{a.policy_decision.value}`, status=`{a.status.value}`"
        for a in actions
    ] or ["- No response actions requested."]

    uncertainty_lines = [f"- {note}" for note in uncertainty_notes] or ["- None"]
    rec_lines = [f"- {rec}" for rec in ai_interpretation.recommendations] or ["- None"]

    markdown_report = "\n".join(
        [
            f"# Incident Report `{report_id}`",
            f"- **Investigation ID:** `{investigation_id}`",
            f"- **Event ID:** `{event.event_id}`",
            f"- **Deterministic Threat Score:** `{score_breakdown.final_score}/100`",
            f"- **Deterministic Verdict:** `{verdict.value}`",
            f"- **Confidence:** `{confidence:.2f}`",
            "",
            "## Observed Facts (Deterministic Telemetry & Audit Data)",
            f"- **Event:** `{event.event_type}` | severity=`{event.severity.value}` | user=`{event.username}` | ip=`{event.source_ip}`",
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
            f"## AI Interpretation (Advisory Only — Reasoner: `{reasoner_mode}`)",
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
