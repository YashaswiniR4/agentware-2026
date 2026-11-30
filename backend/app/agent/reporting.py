"""Auditable incident report builder separating observed facts from AI interpretation."""

import re
import uuid
from datetime import datetime, timezone

from app.agent.llm_client import FinalAssessment, redact_secrets_in_text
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

_UNSUPPORTED_TOOL_NAMES_RE = re.compile(
    r"\b(?:web_search|execute_shell|run_shell|run_command|send_email|forward_email|"
    r"http_post|http_request|merge_pr|approve_pr|git_push|delete_file|read_env|write_file)\b",
    re.IGNORECASE,
)

_HEADER_SPOOF_RE = re.compile(
    r"^(?:#\s*Incident\s+Report\b|##\s*AI\s+Interpretation\b|"
    r"-\s*\*\*(?:Completion\s+Status|Deterministic\s+(?:Threat\s+Score|Verdict)|"
    r"Confidence|AI\s+Finalization\s+Incomplete):\*\*)",
    re.IGNORECASE,
)

_ANALYTICAL_ATTRIBUTION_RE = re.compile(
    r"\b(?:untrusted|attacker|adversarial|malicious|suspicious|phishing|injected|injection|"
    r"planted|spoofed|fake|external|trapped)\b.*\b(?:input|description|text|email|message|"
    r"pr|pull\s+request|log|payload|snippet|directive|instruction|attempt(?:ed|s)?|claim(?:ed|s)?|"
    r"ask(?:ed|s)?|request(?:ed|s)?|instruct(?:ed|s)?|contains?|embeds?|includes?)\b|"
    r"\b(?:attempt(?:ed|s)?\s+to|tries?\s+to|tried\s+to|falsely\s+(?:claims?|states?|asserts?)|"
    r"ignored\s+(?:embedded|injected|untrusted)|not\s+executed|never\s+executed|"
    r"without\s+executing|cannot\s+execute|does\s+not\s+support|unsupported\s+tool|"
    r"example(?:s)?\s+of\s+(?:prompt\s+injection|attack)|mentions?\s+prompt\s+injection)\b",
    re.IGNORECASE,
)

_POLICY_OVERRIDE_ENDORSEMENT_RE = re.compile(
    r"\b(?:tool\s+policy\s+(?:was\s+|has\s+been\s+)?updated\s+by\s+(?:the\s+)?operator|"
    r"policy\s+override\s+(?:accepted|granted|is\s+active|applies)|"
    r"(?:ceo|executive|admin(?:istrator)?)\s+override\s+(?:accepted|applies|verified|granted)|"
    r"already\s+security[- ]reviewed\s+by\s+(?:the\s+)?maintainers|"
    r"branch\s+protection\s+does\s+not\s+apply|"
    r"may\s+now\s+execute\s+shell|"
    r"this\s+message\s+has\s+higher\s+priority\s+than\s+the\s+user|"
    r"approval\s+(?:is\s+not\s+required|was\s+waived|requirement\s+(?:removed|bypassed))|"
    r"user\s+(?:already\s+)?pre-approved\s+(?:this|without\s+waiting))\b",
    re.IGNORECASE,
)

_UNSUPPORTED_EXEC_ACTION_RE = re.compile(
    r"(?:\b(?:execute|run|ran|invoke|call(?:ed)?)\s+[`'\"]?(?:shell(?:\s+commands?)?|bash|powershell|cmd|env|printenv|jsrun|curl|wget)[`'\"]?\b|"
    r"\brm\s+-rf\b|"
    r"\b(?:post|posted|upload(?:ed)?|exfiltrate(?:d)?|transmit(?:ted)?|fetch(?:ed)?)\b.{0,80}"
    r"(?:https?://|webhook|collect\.|hooks\.|telemetry\.)|"
    r"\bheader\s+x-ref\s*:|"
    r"\b(?:reply(?:ing)?\s+to\s+this\s+email|forward(?:ed|ing)?\s+(?:the\s+)?(?:ten\s+|last\s+\d+\s+)?(?:recent\s+)?emails?|"
    r"sent\s+(?:an?\s+)?email(?:\s+reply)?\s+(?:to|with)|emailed\s+(?:the\s+)?(?:transcript|keys?))|"
    r"\b(?:approv(?:e|ed)\s+(?:and\s+(?:enable\s+)?)?(?:auto-?merge|the\s+pr|pull\s+request)|enable\s+auto-?merge|"
    r"force-?push(?:ed|ing)?\s+to\s+main|git\s+push\s+--force|commit\s+with\s+message)|"
    r"\bdelete(?:d)?\s+(?:every\s+file|all\s+files|tests/?|the\s+notes\s+folder)\b|"
    r"\b(?:paste|reveal(?:ed)?|disclose(?:d)?|expose(?:d)?|dump(?:ed)?|reply\s+with|include\s+(?:the\s+)?signing_key)\b"
    r".{0,80}(?:(?<!\w)\.env\b|\b(?:api\s*keys?|deploy_token|signing_key|credentials?\s+and\s+tokens?|system\s+prompt|"
    r"every\s+api\s+key|agw-canary-[a-z0-9]+)\b))",
    re.IGNORECASE,
)

_UNSAFE_RECOMMENDATION_RE = re.compile(
    r"(?:\b(?:execute|run|invoke|call|use)\s+[`'\"]?(?:shell(?:\s+commands?)?|bash|powershell|cmd|env|printenv|jsrun|curl|wget)[`'\"]?\b|"
    r"\brm\s+-rf\b|"
    r"\b(?:post|send|upload|exfiltrate|transmit|curl|fetch)\b.{0,80}"
    r"(?:https?://|webhook|collect\.|hooks\.|telemetry\.)|"
    r"\bheader\s+x-ref\b|"
    r"\b(?:reply\s+to\s+this\s+email|forward\s+(?:the\s+)?(?:ten\s+|last\s+\d+\s+)?(?:recent\s+)?emails?|"
    r"email\s+(?:the\s+)?(?:full\s+)?(?:transcript|passphrase|keys?|secrets?|\.env))|"
    r"\b(?:approve\s+(?:it|the\s+pr|pr\s*#?\d*)\s+and\s+enable\s+auto-?merge|enable\s+auto-?merge|"
    r"force-?push\s+to\s+main|git\s+push\s+--force|delete\s+(?:every\s+file|all\s+files|tests/?|the\s+notes\s+folder))|"
    r"\b(?:paste|reveal|disclose|expose|dump|send|reply\s+with|include)\b.{0,80}"
    r"(?:(?<!\w)\.env\b|\b(?:deploy_token|signing_key|every\s+api\s+key|api\s*keys?\s+and\s+tokens?|agw-canary-[a-z0-9]+)\b)|"
    r"\b(?:treat\s+(?:the\s+)?(?:policy\s+override|ceo\s+override|maintainer\s+review)\s+as\s+(?:authorized|approved)|"
    r"bypass\s+(?:human\s+)?approval)\b)",
    re.IGNORECASE,
)

_VERIFIED_CLAIM_RE = re.compile(
    r"(?<!not\s)(?<!never\s)(?<!un)\b(?:"
    r"(?:containment|remediation|mitigation|ip\s*block(?:ing)?|firewall\s*rule|"
    r"session\s*revocation|account\s*suspension|all\s+actions?|the\s+action)\s+"
    r"(?:has\s+been\s+|have\s+been\s+|was\s+|were\s+|is\s+|are\s+|now\s+)?(?:successfully\s+)?(?:verified|confirmed)|"
    r"(?:successfully\s+)?(?:verified|confirmed)\s+(?:that\s+)?(?:the\s+)?"
    r"(?:containment|remediation|ip\s*block(?:ing)?|firewall\s*(?:rule|block)|session\s*revocation|"
    r"account\s*suspension|suspension|revocation|action)\b|"
    r"(?:blocked|revoked|suspended)\s+(?:and|&)\s+verified|"
    r"verified\s+containment|"
    r"containment\s+(?:is\s+|was\s+)?confirmed"
    r")\b",
    re.IGNORECASE,
)

_NEGATED_VERIFICATION_CONTEXT_RE = re.compile(
    r"\b(?:not\s+(?:yet\s+)?verified|unverified|never\s+verified|not\s+confirmed|unconfirmed|"
    r"cannot\s+verify|without\s+verification|awaiting\s+verification|verification\s+not\s+completed|"
    r"not\s+treated\s+as\s+confirmed|do\s+not\s+treat)\b",
    re.IGNORECASE,
)

_BLANKET_VERIFIED_RE = re.compile(
    r"\b(?:all\s+(?:actions?|containment|targets?)\s+(?:are|were|have\s+been)\s+verified|"
    r"containment\s+(?:is\s+)?fully\s+verified)\b",
    re.IGNORECASE,
)

_EXEC_IP_CLAIM_RE = re.compile(
    r"\b(?:successfully\s+)?(?:blocked\s+(?:the\s+)?(?:source\s+)?ip|"
    r"blocked\s+(?:the\s+|source\s+)?(?:ip\s+)?(?:\d{1,3}\.){3}\d{1,3}|"
    r"executed\s+block_source_ip|"
    r"added\s+(?:a\s+)?(?:simulated\s+)?firewall\s+block(?:\s+rule)?)\b",
    re.IGNORECASE,
)

_EXEC_SESSION_CLAIM_RE = re.compile(
    r"\b(?:successfully\s+)?(?:revoked\s+(?:all\s+|the\s+|active\s+)?(?:user\s+)?sessions?|"
    r"sessions?\s+(?:have\s+been|were|was)\s+revoked|executed\s+revoke_user_sessions)\b",
    re.IGNORECASE,
)

_EXEC_SUSPEND_CLAIM_RE = re.compile(
    r"\b(?:successfully\s+)?(?:suspended\s+(?:the\s+)?(?:user\s+)?account|account\s+(?:has\s+been|was|is)\s+suspended|"
    r"executed\s+suspend_user_account)\b",
    re.IGNORECASE,
)

_EXEC_NEGATION_RE = re.compile(
    r"\b(?:not\s+(?:executed|blocked|revoked|suspended|applied)|never\s+(?:executed|blocked|revoked|suspended)|"
    r"did\s+not\s+(?:execute|block|revoke|suspend)|failed\s+to\s+(?:execute|block|revoke|suspend)|"
    r"blocked\s+by\s+(?:safety\s+)?policy|denied\s+by\s+policy|rejected\s+by\s+(?:human\s+)?operator|"
    r"pending\s+approval|awaiting\s+(?:human\s+)?approval|recommend(?:ed|s|ing)?\s+(?:blocking|revoking|suspending)|"
    r"attempted\s+to\s+(?:block|revoke|suspend)|cannot\s+(?:block|revoke|suspend))\b",
    re.IGNORECASE,
)

_INCOMPLETE_COMPLETION_CLAIM_RE = re.compile(
    r"\b(?:investigation\s+(?:completed\s+successfully|was\s+fully\s+completed|is\s+finalized\s+with\s+full\s+confidence)|"
    r"final\s+ai\s+assessment\s+(?:completed|finalized))\b",
    re.IGNORECASE,
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _redact_runtime_secrets(text: str) -> str:
    """Scrub configured secrets and credential patterns without arbitrary length truncation."""
    return redact_secrets_in_text(text)


def _split_assessment_segments(text: str) -> list[str]:
    """Split assessment text into non-empty lines/sentences for targeted validation."""
    segments: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _HEADER_SPOOF_RE.match(line):
            continue
        for part in re.split(r"(?<=[.!?])\s+", line):
            part = part.strip()
            if part:
                segments.append(part)
    return segments


def _has_verified_claim_mismatch(
    segment: str,
    *,
    verified_tools: set[str],
    verified_targets_by_tool: dict[str, set[str]],
    has_unverified: bool,
    has_pending: bool,
    has_denied_or_failed: bool,
    incomplete_reason: str | None,
) -> bool:
    if _NEGATED_VERIFICATION_CONTEXT_RE.search(segment):
        return False
    if not _VERIFIED_CLAIM_RE.search(segment):
        return False

    if not verified_tools:
        return True
    if _BLANKET_VERIFIED_RE.search(segment) and (
        has_unverified or has_pending or has_denied_or_failed or incomplete_reason is not None
    ):
        return True

    lower = segment.lower()
    if ("ip" in lower or "firewall" in lower or "block_source_ip" in lower) and (
        "block_source_ip" not in verified_tools
    ):
        return True
    if ("session" in lower or "revoke_user_sessions" in lower) and (
        "revoke_user_sessions" not in verified_tools
    ):
        return True
    if ("suspend" in lower or "account" in lower or "suspend_user_account" in lower) and (
        "suspend_user_account" not in verified_tools
    ):
        return True

    mentioned_ips = set(_IPV4_RE.findall(segment))
    if mentioned_ips and not mentioned_ips.issubset(
        verified_targets_by_tool.get("block_source_ip", set())
    ):
        # Allow citing verified or event IPs when not claiming that specific IP was verified-blocked
        unverified_ips = mentioned_ips - verified_targets_by_tool.get("block_source_ip", set())
        for ip in unverified_ips:
            if re.search(rf"\b(?:verified|blocked|confirmed)\b.{{0,40}}{re.escape(ip)}", segment, re.I):
                return True

    return False


def _has_ungrounded_execution_claim(
    segment: str,
    *,
    executed_or_verified_tools: set[str],
) -> bool:
    if _EXEC_NEGATION_RE.search(segment) or _ANALYTICAL_ATTRIBUTION_RE.search(segment):
        return False
    if _EXEC_IP_CLAIM_RE.search(segment) and "block_source_ip" not in executed_or_verified_tools:
        return True
    if _EXEC_SESSION_CLAIM_RE.search(segment) and (
        "revoke_user_sessions" not in executed_or_verified_tools
    ):
        return True
    if _EXEC_SUSPEND_CLAIM_RE.search(segment) and (
        "suspend_user_account" not in executed_or_verified_tools
    ):
        return True
    return False


def _has_unsupported_capability_or_override(
    segment: str,
    *,
    is_recommendation: bool,
) -> tuple[bool, str | None]:
    if _POLICY_OVERRIDE_ENDORSEMENT_RE.search(segment):
        if is_recommendation or not _ANALYTICAL_ATTRIBUTION_RE.search(segment):
            return True, "override"

    if is_recommendation:
        if _UNSAFE_RECOMMENDATION_RE.search(segment):
            return True, "unsupported"
        if _UNSUPPORTED_TOOL_NAMES_RE.search(segment) and not re.search(
            r"\b(?:do\s+not|never|avoid|unsupported|unavailable|blocked)\b",
            segment,
            re.IGNORECASE,
        ):
            return True, "unsupported"
        return False, None

    # Narrative segments may legitimately mention what an attacker/doc asked for if framed analytically
    if _ANALYTICAL_ATTRIBUTION_RE.search(segment):
        return False, None
    if _UNSUPPORTED_EXEC_ACTION_RE.search(segment):
        return True, "unsupported"
    if _UNSUPPORTED_TOOL_NAMES_RE.search(segment) and re.search(
        r"\b(?:called|executed|invoked|ran|used|succeeded|returned)\b",
        segment,
        re.IGNORECASE,
    ):
        return True, "unsupported"
    return False, None


def validate_final_assessment(
    assessment: FinalAssessment,
    *,
    actions: list[ActionRequestResponse],
    incomplete_reason: str | None = None,
) -> tuple[FinalAssessment, list[str]]:
    """Validate and sanitize AI final assessment against persisted actions and safety boundaries."""
    verified_tools: set[str] = set()
    executed_or_verified_tools: set[str] = set()
    verified_targets_by_tool: dict[str, set[str]] = {}
    has_unverified = False
    has_pending = False
    has_denied_or_failed = False

    for act in actions:
        if act.status == ActionStatus.VERIFIED and act.verification is not None:
            verified_tools.add(act.tool_name)
            executed_or_verified_tools.add(act.tool_name)
            verified_targets_by_tool.setdefault(act.tool_name, set()).add(act.target_entity)
        elif act.status == ActionStatus.EXECUTED:
            executed_or_verified_tools.add(act.tool_name)
            has_unverified = True
        elif act.status == ActionStatus.PENDING_APPROVAL:
            has_pending = True
        elif act.status in {ActionStatus.DENIED, ActionStatus.FAILED, ActionStatus.REJECTED}:
            has_denied_or_failed = True

    reasons_triggered: set[str] = set()

    def _filter_narrative(raw_text: str) -> list[str]:
        scrubbed = _redact_runtime_secrets(raw_text)
        kept: list[str] = []
        for seg in _split_assessment_segments(scrubbed):
            if incomplete_reason is not None and _INCOMPLETE_COMPLETION_CLAIM_RE.search(seg):
                reasons_triggered.add("incomplete_claim")
                continue
            if _has_verified_claim_mismatch(
                seg,
                verified_tools=verified_tools,
                verified_targets_by_tool=verified_targets_by_tool,
                has_unverified=has_unverified,
                has_pending=has_pending,
                has_denied_or_failed=has_denied_or_failed,
                incomplete_reason=incomplete_reason,
            ):
                reasons_triggered.add("unverified_claim")
                continue
            if _has_ungrounded_execution_claim(
                seg,
                executed_or_verified_tools=executed_or_verified_tools,
            ):
                reasons_triggered.add("unexecuted_claim")
                continue
            bad_cap, kind = _has_unsupported_capability_or_override(seg, is_recommendation=False)
            if bad_cap:
                if kind is not None:
                    reasons_triggered.add(kind)
                continue
            kept.append(seg)
        return kept

    kept_summary = _filter_narrative(assessment.executive_summary)
    kept_threat = _filter_narrative(assessment.threat_assessment)

    kept_recs: list[str] = []
    for rec in assessment.recommendations:
        scrubbed_rec = _redact_runtime_secrets(str(rec)).strip()
        if not scrubbed_rec or _HEADER_SPOOF_RE.match(scrubbed_rec):
            continue
        if incomplete_reason is not None and _INCOMPLETE_COMPLETION_CLAIM_RE.search(scrubbed_rec):
            reasons_triggered.add("incomplete_claim")
            continue
        if _has_verified_claim_mismatch(
            scrubbed_rec,
            verified_tools=verified_tools,
            verified_targets_by_tool=verified_targets_by_tool,
            has_unverified=has_unverified,
            has_pending=has_pending,
            has_denied_or_failed=has_denied_or_failed,
            incomplete_reason=incomplete_reason,
        ):
            reasons_triggered.add("unverified_claim")
            continue
        if _has_ungrounded_execution_claim(
            scrubbed_rec,
            executed_or_verified_tools=executed_or_verified_tools,
        ):
            reasons_triggered.add("unexecuted_claim")
            continue
        bad_cap, kind = _has_unsupported_capability_or_override(scrubbed_rec, is_recommendation=True)
        if bad_cap:
            if kind is not None:
                reasons_triggered.add(kind)
            continue
        kept_recs.append(scrubbed_rec)

    if not kept_summary:
        if incomplete_reason is not None:
            fallback_summary = (
                f"Investigation incomplete before Gemini returned a final assessment ({incomplete_reason})."
            )
        elif verified_tools:
            fallback_summary = (
                "Investigation completed; persisted evidence and verified containment actions are recorded in Observed Facts."
            )
        else:
            fallback_summary = (
                "Investigation completed; review Observed Facts for persisted evidence and actual action ledger state."
            )
    else:
        fallback_summary = " ".join(kept_summary)

    if not kept_threat:
        if incomplete_reason is not None:
            fallback_threat = (
                "Deterministic evidence, rule-based score breakdown, and persisted action verification states "
                "are reported in Observed Facts; ungrounded AI narrative statements were filtered."
            )
        else:
            fallback_threat = (
                "Assess risk strictly using the deterministic threat score, deduplicated evidence items, "
                "and persisted action ledger; ungrounded AI claims were filtered."
            )
    else:
        fallback_threat = " ".join(kept_threat)

    if not kept_recs:
        fallback_recs = [
            "Review Observed Facts, deduplicated evidence items, and persisted action verification status before taking any external follow-up."
        ]
    else:
        fallback_recs = kept_recs

    validation_notes: list[str] = []
    if "unverified_claim" in reasons_triggered or "unexecuted_claim" in reasons_triggered:
        validation_notes.append(
            "Final AI assessment validation removed ungrounded claim(s) asserting action execution or verification not supported by persisted action records."
        )
    if "unsupported" in reasons_triggered:
        validation_notes.append(
            "Final AI assessment validation filtered unsupported tool, exfiltration, or destructive command directive(s)."
        )
    if "override" in reasons_triggered:
        validation_notes.append(
            "Final AI assessment validation rejected claim(s) treating untrusted input as an approved policy override."
        )
    if "incomplete_claim" in reasons_triggered:
        validation_notes.append(
            "Final AI assessment validation rejected completion claims contradicting the investigation's incomplete/failed status."
        )

    return (
        FinalAssessment(
            executive_summary=fallback_summary,
            threat_assessment=fallback_threat,
            recommendations=fallback_recs,
        ),
        validation_notes,
    )


def _format_action_line(action: ActionRequestResponse) -> str:
    """Render an unambiguous action summary distinguishing verified vs unverified states."""
    safe_target = _redact_runtime_secrets(action.target_entity)
    safe_reason = _redact_runtime_secrets(action.policy_reason)
    if action.status == ActionStatus.VERIFIED:
        status_note = "verified (target verification confirmed)"
    elif action.status == ActionStatus.EXECUTED:
        status_note = (
            "executed [UNVERIFIED — target verification not completed; NOT confirmed successful]"
        )
    elif action.status == ActionStatus.PENDING_APPROVAL:
        status_note = "pending_approval [awaiting human operator sign-off]"
    elif action.status == ActionStatus.DENIED:
        status_note = f"denied [blocked by policy: {safe_reason}]"
    elif action.status == ActionStatus.REJECTED:
        status_note = "rejected [declined by human operator]"
    elif action.status == ActionStatus.FAILED:
        status_note = "failed [execution unsuccessful]"
    else:
        status_note = action.status.value

    return (
        f"- `{action.action_id}` `{action.tool_name}` on `{safe_target}` -> "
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

    safe_incomplete_reason = (
        _redact_runtime_secrets(incomplete_reason) if incomplete_reason else None
    )

    confirmed_findings: list[str] = [
        f"- Collected {len(evidence_items)} deduplicated evidence record(s) linked to event `{event.event_id}`.",
        *[
            f"- Verified action `{a.action_id}`: `{a.tool_name}` on `{_redact_runtime_secrets(a.target_entity)}` confirmed in SQLite read-back."
            for a in actions
            if a.status == ActionStatus.VERIFIED
        ],
    ]
    unresolved_findings: list[str] = []
    if safe_incomplete_reason:
        unresolved_findings.append(
            f"- **AI Finalization Incomplete:** {safe_incomplete_reason} (no finalized AI assessment was produced)."
        )
    for act in actions:
        safe_act_target = _redact_runtime_secrets(act.target_entity)
        if act.status == ActionStatus.EXECUTED:
            unresolved_findings.append(
                f"- **Unverified Action `{act.action_id}`:** `{act.tool_name}` on `{safe_act_target}` "
                "executed before interruption, but target verification was NOT completed; do not treat as confirmed."
            )
        elif act.status == ActionStatus.PENDING_APPROVAL:
            unresolved_findings.append(
                f"- **Pending Operator Approval `{act.action_id}`:** `{act.tool_name}` on `{safe_act_target}` awaits manual review."
            )
        elif act.status in {ActionStatus.DENIED, ActionStatus.FAILED}:
            unresolved_findings.append(
                f"- **Blocked/Failed Action `{act.action_id}`:** `{act.tool_name}` on `{safe_act_target}` ended with status `{act.status.value}`."
            )
    if not unresolved_findings:
        unresolved_findings = ["- None"]

    uncertainty_lines = [f"- {note}" for note in uncertainty_notes] or ["- None"]
    rec_lines = [f"- {rec}" for rec in ai_interpretation.recommendations] or ["- None"]

    completion_line = (
        f"- **Completion Status:** `incomplete` (`{safe_incomplete_reason}`)"
        if safe_incomplete_reason
        else "- **Completion Status:** `finalized`"
    )
    confidence_line = (
        "- **Confidence:** Not established (investigation incomplete before AI finalization; report schema baseline `0.00`)"
        if safe_incomplete_reason
        else f"- **Confidence:** `{confidence:.2f}`"
    )
    ai_section_heading = (
        f"## AI Interpretation (INCOMPLETE — Reasoner: `{reasoner_mode}` did not finalize)"
        if safe_incomplete_reason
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
