"""Bounded autonomous investigation orchestrator and human-approval resume workflow."""

import json
import os
import sqlite3
import time
import uuid

_IMMUTABLE_INTEL_TOOLS = {
    "lookup_ip_reputation",
    "inspect_auth_and_host_logs",
    "query_event_history",
}


class _BudgetExhaustedError(RuntimeError):
    """Raised when iteration or tool-call budget stops execution before final AI response."""

from fastapi import HTTPException, status

from app.agent.llm_client import (
    AgentReasoner,
    FinalAssessment,
    LLMConfigurationError,
    LLMExecutionError,
    build_reasoner_from_env,
    sanitize_structured_value,
)
from app.agent.policy import evaluate_simulated_action, get_emergency_stop_state
from app.agent.reporting import (
    _redact_runtime_secrets,
    build_incident_report,
    validate_final_assessment,
)
from app.agent.scoring import compute_deterministic_score, determine_verdict
from app.agent.tools.intel_tools import register_intel_tools
from app.agent.tools.registry import (
    ToolCategory,
    ToolExecutionContext,
    ToolRegistry,
)
from app.agent.tools.response_tools import (
    VerifyContainmentStateArgs,
    register_response_tools,
)
from app.database import (
    append_investigation_step,
    create_action_request,
    create_investigation_record,
    get_action_request,
    get_incident_report,
    get_investigation_detail,
    get_security_event_by_id,
    list_action_requests,
    list_evidence_items,
    record_evidence_item,
    save_incident_report,
    update_action_request,
    update_investigation_record,
)
from app.models import (
    ActionRequestResponse,
    ActionStatus,
    InvestigationResponse,
    InvestigationStatus,
    InvestigationVerdict,
    PolicyDecision,
    SecurityEventResponse,
    StepType,
)


def build_default_registry() -> ToolRegistry:
    """Create a ToolRegistry containing all read-only, action, and verification tools."""
    registry = ToolRegistry()
    register_intel_tools(registry)
    register_response_tools(registry)
    return registry


def _int_env(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _float_env(name: str, default: float, minimum: float = 0.05) -> float:
    raw = os.getenv(name, str(default)).strip()
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


def _sanitize_error_message(exc: Exception) -> str:
    """Return a concise, secret-safe error message for persistence and API responses."""
    raw = str(exc).strip() or type(exc).__name__
    return _redact_runtime_secrets(raw)[:300]


def _sanitize_audit_value(value: object) -> object:
    """Recursively redact configured runtime secrets and token patterns before persisting."""
    return sanitize_structured_value(value)


def _sanitize_audit_dict(value: dict[str, object]) -> dict[str, object]:
    """Sanitize a mapping for SQLite/audit persistence without mutating the original dict."""
    cleaned = sanitize_structured_value(value)
    return cleaned if isinstance(cleaned, dict) else {"value": cleaned}


def _action_matches_verification(
    action: ActionRequestResponse,
    verification_data: dict[str, object],
) -> bool:
    """Confirm a verification read-back strictly matches the action's own target and expected state."""
    if action.tool_name == "block_source_ip":
        return (
            verification_data.get("verified_ip") == action.target_entity
            and verification_data.get("ip_blocked") is True
        )
    if action.tool_name == "revoke_user_sessions":
        return (
            verification_data.get("verified_username") == action.target_entity
            and verification_data.get("user_found") is True
            and verification_data.get("active_session_count") == 0
        )
    if action.tool_name == "suspend_user_account":
        return (
            verification_data.get("verified_username") == action.target_entity
            and verification_data.get("user_found") is True
            and verification_data.get("user_suspended") is True
            and verification_data.get("active_session_count") == 0
        )
    return False


def _mark_verified_actions(
    conn: sqlite3.Connection,
    investigation_id: str,
    verification_data: dict[str, object],
) -> None:
    """Mark only EXECUTED actions whose specific target and post-state match the read-back."""
    safe_verification = _sanitize_audit_dict(verification_data)
    for action in list_action_requests(conn, investigation_id):
        if action.status == ActionStatus.EXECUTED and _action_matches_verification(
            action, verification_data
        ):
            update_action_request(
                conn,
                action_id=action.action_id,
                status=ActionStatus.VERIFIED,
                verification=safe_verification,
            )


def _persist_tool_evidence(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    event_id: str,
    evidence_drafts: list[object],
) -> list[str]:
    refs: list[str] = []
    for draft in evidence_drafts:
        sanitized_finding = _sanitize_audit_dict(draft.structured_finding)  # type: ignore[attr-defined]
        item, _created = record_evidence_item(
            conn,
            investigation_id=investigation_id,
            event_id=event_id,
            source_tool=draft.source_tool,  # type: ignore[attr-defined]
            structured_finding=sanitized_finding,
            classification=draft.classification,  # type: ignore[attr-defined]
            deduplication_key=draft.deduplication_key,  # type: ignore[attr-defined]
        )
        refs.append(item.evidence_id)
    return refs


def run_synchronous_investigation(
    conn: sqlite3.Connection,
    *,
    event_id: str,
    reasoner: AgentReasoner | None = None,
    registry: ToolRegistry | None = None,
) -> InvestigationResponse:
    """Run an end-to-end synchronous autonomous investigation for a stored security event."""
    event = get_security_event_by_id(conn, event_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event '{event_id}' not found.",
        )

    active_reasoner = reasoner or build_reasoner_from_env()
    active_registry = registry or build_default_registry()

    max_iterations = _int_env("AGENT_MAX_ITERATIONS", 8)
    max_tool_calls = _int_env("AGENT_MAX_TOOL_CALLS", 12)
    total_timeout_seconds = _float_env("INVESTIGATION_TIMEOUT_SECONDS", 120.0)

    investigation_id = f"inv-{uuid.uuid4().hex[:12]}"
    create_investigation_record(
        conn,
        investigation_id=investigation_id,
        event_id=event_id,
        reasoner_mode=active_reasoner.mode_name,
    )

    ctx = ToolExecutionContext(conn=conn, investigation_id=investigation_id, event=event)
    declarations = active_registry.list_gemini_declarations()
    history: list[dict[str, object]] = []

    iteration_count = 0
    tool_call_count = 0
    needs_verification = False
    final_assessment: FinalAssessment | None = None
    start_monotonic = time.monotonic()
    cached_tool_results: dict[tuple[str, str, int], dict[str, object]] = {}
    mutation_epoch = 0

    try:
        while iteration_count < max_iterations:
            if (time.monotonic() - start_monotonic) > total_timeout_seconds:
                raise TimeoutError(
                    f"Total investigation timeout exceeded ({total_timeout_seconds:.1f}s)."
                )

            iteration_count += 1
            turn = active_reasoner.next_turn(
                event=event,
                tool_declarations=declarations,
                history=history,
            )

            append_investigation_step(
                conn,
                investigation_id=investigation_id,
                step_type=StepType.DECISION_SUMMARY,
                decision_summary=_redact_runtime_secrets(turn.decision_summary),
            )

            if not turn.tool_calls:
                final_assessment = turn.final_assessment or FinalAssessment(
                    executive_summary="Investigation completed.",
                    threat_assessment="Assessment synthesized from collected evidence.",
                    recommendations=["Review deterministic score and audit trace."],
                )
                break

            history.append(
                {
                    "role": "model_tool_calls",
                    "tool_calls": [
                        {
                            "name": tc.name,
                            "arguments": tc.arguments,
                            "thought_signature": tc.thought_signature,
                        }
                        for tc in turn.tool_calls
                    ],
                }
            )

            turn_responses: list[dict[str, object]] = []
            for tc in turn.tool_calls:
                if (time.monotonic() - start_monotonic) > total_timeout_seconds:
                    raise TimeoutError(
                        f"Total investigation timeout exceeded ({total_timeout_seconds:.1f}s)."
                    )
                if tool_call_count >= max_tool_calls:
                    raise _BudgetExhaustedError(
                        f"Maximum tool call budget exceeded ({max_tool_calls})."
                    )

                tool_call_count += 1
                safe_tool_name = _redact_runtime_secrets(tc.name)
                sanitized_input = _sanitize_audit_value(tc.arguments)
                append_investigation_step(
                    conn,
                    investigation_id=investigation_id,
                    step_type=StepType.TOOL_CALL,
                    decision_summary=f"Calling tool '{safe_tool_name}'.",
                    tool_name=safe_tool_name,
                    tool_input=(
                        sanitized_input if isinstance(sanitized_input, dict) else {"value": sanitized_input}
                    ),
                )

                validated_args, validation_err = active_registry.validate_args(
                    tc.name, tc.arguments
                )
                spec = active_registry.get(tc.name)
                if validation_err is not None or spec is None or validated_args is None:
                    err_msg = _redact_runtime_secrets(
                        validation_err or f"Unknown tool '{tc.name}'."
                    )
                    append_investigation_step(
                        conn,
                        investigation_id=investigation_id,
                        step_type=StepType.ERROR,
                        decision_summary=f"Tool validation failed for '{safe_tool_name}'.",
                        tool_name=safe_tool_name,
                        tool_observation={"success": False, "error": err_msg},
                    )
                    turn_responses.append(
                        {"name": tc.name, "response": {"success": False, "error": err_msg}}
                    )
                    continue

                canonical_args = json.dumps(
                    validated_args.model_dump(mode="json"),
                    sort_keys=True,
                )

                if spec.category in {ToolCategory.READ_ONLY, ToolCategory.VERIFICATION}:
                    cache_epoch = (
                        0 if spec.name in _IMMUTABLE_INTEL_TOOLS else mutation_epoch
                    )
                    cache_key = (spec.name, canonical_args, cache_epoch)
                    if cache_key in cached_tool_results:
                        cached_payload = dict(cached_tool_results[cache_key])
                        append_investigation_step(
                            conn,
                            investigation_id=investigation_id,
                            step_type=StepType.TOOL_OBSERVATION,
                            decision_summary=(
                                f"Skipped duplicate '{spec.name}' call; reusing prior observation."
                            ),
                            tool_name=spec.name,
                            tool_observation=_sanitize_audit_dict(
                                {
                                    "duplicate_skipped": True,
                                    "cached_observation": cached_payload.get("data"),
                                }
                            ),
                        )
                        turn_responses.append(
                            {
                                "name": tc.name,
                                "response": {
                                    **cached_payload,
                                    "duplicate_skipped": True,
                                    "message": (
                                        "Identical tool call already executed; reuse prior observation "
                                        "and proceed toward final JSON assessment without repeating."
                                    ),
                                },
                            }
                        )
                        continue

                    res = active_registry.execute_validated(spec, validated_args, ctx)
                    refs = _persist_tool_evidence(
                        conn,
                        investigation_id=investigation_id,
                        event_id=event.event_id,
                        evidence_drafts=res.evidence_drafts,
                    )
                    safe_data = _sanitize_audit_dict(res.data)
                    safe_err = _redact_runtime_secrets(res.error) if res.error else None
                    if spec.category == ToolCategory.VERIFICATION and res.success:
                        _mark_verified_actions(conn, investigation_id, res.data)
                        still_unverified = any(
                            a.status == ActionStatus.EXECUTED
                            for a in list_action_requests(conn, investigation_id)
                        )
                        needs_verification = still_unverified
                        append_investigation_step(
                            conn,
                            investigation_id=investigation_id,
                            step_type=StepType.VERIFICATION,
                            decision_summary=f"Verified containment state via '{tc.name}'.",
                            tool_name=tc.name,
                            tool_observation=safe_data,
                            evidence_refs=refs,
                            verification_result=safe_data,
                            duration_ms=res.duration_ms,
                        )
                    else:
                        append_investigation_step(
                            conn,
                            investigation_id=investigation_id,
                            step_type=StepType.TOOL_OBSERVATION,
                            decision_summary=f"Observed output from '{tc.name}'.",
                            tool_name=tc.name,
                            tool_observation=safe_data if res.success else {"error": safe_err},
                            evidence_refs=refs,
                            duration_ms=res.duration_ms,
                        )
                    resp_payload: dict[str, object] = (
                        {"success": True, "data": safe_data}
                        if res.success
                        else {"success": False, "error": safe_err}
                    )
                    if res.success:
                        cached_tool_results[cache_key] = dict(resp_payload)
                    turn_responses.append({"name": tc.name, "response": resp_payload})
                    continue

                # SIMULATED_ACTION: always evaluate deterministic score + backend policy first
                current_evidence = list_evidence_items(conn, investigation_id)
                current_breakdown, _, _ = compute_deterministic_score(event, current_evidence)
                policy_eval = evaluate_simulated_action(
                    conn,
                    tool_name=spec.name,
                    validated_args=validated_args,
                    threat_score=current_breakdown.final_score,
                    event=event,
                    evidence_items=current_evidence,
                    allow_approved_execution=False,
                )

                existing_action = next(
                    (
                        act
                        for act in list_action_requests(conn, investigation_id)
                        if act.tool_name == spec.name
                        and act.target_entity == policy_eval.target_entity
                    ),
                    None,
                )
                if existing_action is not None:
                    append_investigation_step(
                        conn,
                        investigation_id=investigation_id,
                        step_type=StepType.TOOL_OBSERVATION,
                        decision_summary=(
                            f"Skipped duplicate action '{spec.name}' on '{policy_eval.target_entity}' "
                            f"(already '{existing_action.status.value}')."
                        ),
                        tool_name=spec.name,
                        tool_observation={
                            "duplicate_skipped": True,
                            "action_id": existing_action.action_id,
                            "existing_status": existing_action.status.value,
                        },
                    )
                    turn_responses.append(
                        {
                            "name": spec.name,
                            "response": {
                                "success": existing_action.status
                                not in {ActionStatus.DENIED, ActionStatus.FAILED},
                                "duplicate_skipped": True,
                                "action_id": existing_action.action_id,
                                "status": existing_action.status.value,
                                "message": (
                                    f"Action '{spec.name}' on '{policy_eval.target_entity}' was already "
                                    f"processed ({existing_action.status.value}); do not execute twice."
                                ),
                            },
                        }
                    )
                    continue

                safe_target_entity = _redact_runtime_secrets(policy_eval.target_entity)
                safe_policy_reason = _redact_runtime_secrets(policy_eval.reason)
                sanitized_action_args = _sanitize_audit_dict(validated_args.model_dump(mode="json"))

                append_investigation_step(
                    conn,
                    investigation_id=investigation_id,
                    step_type=StepType.POLICY_DECISION,
                    decision_summary=safe_policy_reason,
                    tool_name=spec.name,
                    policy_decision=policy_eval.decision.value,
                )

                if policy_eval.decision == PolicyDecision.DENIED:
                    action_rec = create_action_request(
                        conn,
                        investigation_id=investigation_id,
                        tool_name=spec.name,
                        target_entity=safe_target_entity,
                        arguments=sanitized_action_args,
                        policy_decision=PolicyDecision.DENIED,
                        policy_reason=safe_policy_reason,
                        status=ActionStatus.DENIED,
                    )
                    turn_responses.append(
                        {
                            "name": spec.name,
                            "response": {
                                "success": False,
                                "policy_decision": "denied",
                                "action_id": action_rec.action_id,
                                "error": safe_policy_reason,
                            },
                        }
                    )
                    continue

                if policy_eval.decision == PolicyDecision.REQUIRES_APPROVAL:
                    action_rec = create_action_request(
                        conn,
                        investigation_id=investigation_id,
                        tool_name=spec.name,
                        target_entity=safe_target_entity,
                        arguments=sanitized_action_args,
                        policy_decision=PolicyDecision.REQUIRES_APPROVAL,
                        policy_reason=safe_policy_reason,
                        status=ActionStatus.PENDING_APPROVAL,
                    )
                    append_investigation_step(
                        conn,
                        investigation_id=investigation_id,
                        step_type=StepType.APPROVAL_REQUESTED,
                        decision_summary=(
                            f"Queued '{spec.name}' on '{safe_target_entity}' "
                            f"for human approval ({action_rec.action_id})."
                        ),
                        tool_name=spec.name,
                        policy_decision=PolicyDecision.REQUIRES_APPROVAL.value,
                    )
                    turn_responses.append(
                        {
                            "name": spec.name,
                            "response": {
                                "success": True,
                                "status": "pending_approval",
                                "action_id": action_rec.action_id,
                                "message": safe_policy_reason,
                            },
                        }
                    )
                    continue

                # PERMITTED low-impact simulated action (persisted arguments sanitized; in-memory args preserved)
                action_rec = create_action_request(
                    conn,
                    investigation_id=investigation_id,
                    tool_name=spec.name,
                    target_entity=safe_target_entity,
                    arguments=sanitized_action_args,
                    policy_decision=PolicyDecision.PERMITTED,
                    policy_reason=safe_policy_reason,
                    status=ActionStatus.EXECUTED,
                )
                res = active_registry.execute_validated(
                    spec,
                    validated_args,
                    ctx,
                    allow_simulated_action=True,
                )
                if not res.success:
                    safe_action_err = _redact_runtime_secrets(res.error or "Simulated action failed.")
                    update_action_request(
                        conn,
                        action_id=action_rec.action_id,
                        status=ActionStatus.FAILED,
                    )
                    append_investigation_step(
                        conn,
                        investigation_id=investigation_id,
                        step_type=StepType.ERROR,
                        decision_summary=f"Simulated action '{spec.name}' failed.",
                        tool_name=spec.name,
                        tool_observation={"error": safe_action_err},
                    )
                    turn_responses.append(
                        {"name": spec.name, "response": {"success": False, "error": safe_action_err}}
                    )
                    continue

                needs_verification = True
                mutation_epoch += 1
                refs = _persist_tool_evidence(
                    conn,
                    investigation_id=investigation_id,
                    event_id=event.event_id,
                    evidence_drafts=res.evidence_drafts,
                )
                safe_action_data = _sanitize_audit_dict(res.data)
                append_investigation_step(
                    conn,
                    investigation_id=investigation_id,
                    step_type=StepType.TOOL_OBSERVATION,
                    decision_summary=f"Executed permitted simulated action '{spec.name}'.",
                    tool_name=spec.name,
                    tool_observation=safe_action_data,
                    evidence_refs=refs,
                    duration_ms=res.duration_ms,
                )
                turn_responses.append(
                    {
                        "name": spec.name,
                        "response": {
                            "success": True,
                            "action_id": action_rec.action_id,
                            "data": safe_action_data,
                        },
                    }
                )

            history.append({"role": "tool_responses", "responses": turn_responses})
            update_investigation_record(
                conn,
                investigation_id=investigation_id,
                status=InvestigationStatus.RUNNING,
                iteration_count=iteration_count,
                tool_call_count=tool_call_count,
            )

        else:
            # Loop exhausted max_iterations without final_assessment
            raise _BudgetExhaustedError(
                f"Investigation reached max iteration limit ({max_iterations}) without finalizing."
            )

        # Enforce mandatory per-target verification for any unverified executed actions
        if needs_verification or any(
            a.status == ActionStatus.EXECUTED
            for a in list_action_requests(conn, investigation_id)
        ):
            _verify_unverified_actions(conn, active_registry, ctx, event)

        return _finalize_investigation_and_report(
            conn,
            investigation_id=investigation_id,
            event=event,
            reasoner_mode=active_reasoner.mode_name,
            iteration_count=iteration_count,
            tool_call_count=tool_call_count,
            final_assessment=final_assessment,
        )

    except _BudgetExhaustedError as exc:
        err_text = _sanitize_error_message(exc)
        append_investigation_step(
            conn,
            investigation_id=investigation_id,
            step_type=StepType.ERROR,
            decision_summary=f"Investigation terminated with error: {err_text}",
        )
        # Preserve persisted evidence and already-executed actions without running extra tools
        # or auto-verifying past budget exhaustion.
        return _finalize_investigation_and_report(
            conn,
            investigation_id=investigation_id,
            event=event,
            reasoner_mode=active_reasoner.mode_name,
            iteration_count=iteration_count,
            tool_call_count=tool_call_count,
            final_assessment=None,
            incomplete_reason=err_text,
        )

    except (TimeoutError, LLMConfigurationError, LLMExecutionError, RuntimeError) as exc:
        err_text = _sanitize_error_message(exc)
        append_investigation_step(
            conn,
            investigation_id=investigation_id,
            step_type=StepType.ERROR,
            decision_summary=f"Investigation terminated with error: {err_text}",
        )
        update_investigation_record(
            conn,
            investigation_id=investigation_id,
            status=InvestigationStatus.FAILED,
            iteration_count=iteration_count,
            tool_call_count=tool_call_count,
            error_message=err_text,
            completed=True,
        )
        detail = get_investigation_detail(conn, investigation_id)
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Investigation record missing after failure.",
            ) from exc
        return detail


def _verify_unverified_actions(
    conn: sqlite3.Connection,
    registry: ToolRegistry,
    ctx: ToolExecutionContext,
    event: SecurityEventResponse,
    *,
    action_ids: set[str] | None = None,
) -> list[dict[str, object]]:
    """Verify remaining EXECUTED actions against their own specific target_entity."""
    verify_spec = registry.get("verify_containment_state")
    if verify_spec is None:
        raise RuntimeError("verify_containment_state tool is not registered.")

    results: list[dict[str, object]] = []
    unverified = [
        a for a in list_action_requests(conn, ctx.investigation_id)
        if a.status == ActionStatus.EXECUTED
        and (action_ids is None or a.action_id in action_ids)
    ]
    for action in unverified:
        if action.tool_name == "block_source_ip":
            verify_args = VerifyContainmentStateArgs(ip_address=action.target_entity)
        elif action.tool_name in {"revoke_user_sessions", "suspend_user_account"}:
            verify_args = VerifyContainmentStateArgs(username=action.target_entity)
        else:
            verify_args = VerifyContainmentStateArgs(
                username=event.username,
                ip_address=event.source_ip,
            )

        verify_res = registry.execute_validated(verify_spec, verify_args, ctx)
        refs = _persist_tool_evidence(
            conn,
            investigation_id=ctx.investigation_id,
            event_id=event.event_id,
            evidence_drafts=verify_res.evidence_drafts,
        )
        safe_verify_data = _sanitize_audit_dict(verify_res.data)
        safe_verify_err = (
            _redact_runtime_secrets(verify_res.error) if verify_res.error else None
        )
        if verify_res.success:
            _mark_verified_actions(conn, ctx.investigation_id, verify_res.data)
        append_investigation_step(
            conn,
            investigation_id=ctx.investigation_id,
            step_type=StepType.VERIFICATION,
            decision_summary=(
                f"Verified simulated containment state for '{action.tool_name}' on "
                f"'{_redact_runtime_secrets(action.target_entity)}'."
            ),
            tool_name="verify_containment_state",
            tool_observation=safe_verify_data if verify_res.success else {"error": safe_verify_err},
            evidence_refs=refs,
            verification_result=safe_verify_data if verify_res.success else None,
            duration_ms=verify_res.duration_ms,
        )
        if verify_res.success:
            results.append(safe_verify_data)
    return results


def _finalize_investigation_and_report(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    event: SecurityEventResponse,
    reasoner_mode: str,
    iteration_count: int,
    tool_call_count: int,
    final_assessment: FinalAssessment | None,
    incomplete_reason: str | None = None,
    preserve_completed_at: bool = False,
) -> InvestigationResponse:
    evidence_items = list_evidence_items(conn, investigation_id)
    actions = list_action_requests(conn, investigation_id)
    breakdown, confidence, uncertainty_notes = compute_deterministic_score(event, evidence_items)
    existing_report = get_incident_report(conn, investigation_id)

    has_pending = any(a.status == ActionStatus.PENDING_APPROVAL for a in actions)
    has_unverified = any(a.status == ActionStatus.EXECUTED for a in actions)

    if incomplete_reason is not None:
        # Budget/execution terminated incomplete before Gemini returned a final assessment:
        # preserve deterministic evidence/actions without claiming completion or inventing AI confidence.
        verdict = InvestigationVerdict.INCONCLUSIVE
        inv_status = InvestigationStatus.FAILED
        inv_confidence: float | None = None
        report_confidence = 0.0
        uncertainty_notes.append(
            f"Investigation incomplete ({incomplete_reason}); no finalized AI assessment or confidence score was produced."
        )
        if has_unverified:
            uncertainty_notes.append(
                "One or more simulated actions were executed but remain unverified; do not treat unverified actions as confirmed containment."
            )
        if has_pending:
            uncertainty_notes.append(
                "One or more high-impact simulated actions remain awaiting human operator approval."
            )
        if existing_report is not None:
            for prev_note in existing_report.uncertainty_notes:
                if (
                    not has_pending
                    and prev_note
                    == "One or more high-impact simulated actions remain awaiting human operator approval."
                ):
                    continue
                if (
                    not has_unverified
                    and prev_note
                    == "One or more simulated actions were executed but remain unverified; do not treat unverified actions as confirmed containment."
                ):
                    continue
                if prev_note not in uncertainty_notes:
                    uncertainty_notes.append(prev_note)

        assessment = final_assessment or FinalAssessment(
            executive_summary=(
                f"Investigation incomplete before Gemini returned a final assessment ({incomplete_reason})."
            ),
            threat_assessment=(
                "No final AI assessment was produced because execution reached its bounded budget; "
                "only deterministic evidence, rule-based score breakdown, and persisted action verification states are reported."
            ),
            recommendations=[
                "Inspect the persisted evidence ledger, audit timeline, and action verification status manually.",
                "Verify or review any executed-unverified or pending-approval containment actions before closing.",
            ],
        )
        report_label = "Generated incomplete incident report"
    else:
        verdict = determine_verdict(breakdown.final_score, actions)
        if has_pending:
            uncertainty_notes.append(
                "One or more high-impact simulated actions are awaiting human operator approval."
            )
        if has_unverified:
            uncertainty_notes.append(
                "One or more simulated actions remain unverified."
            )
        inv_status = (
            InvestigationStatus.AWAITING_APPROVAL
            if has_pending
            else InvestigationStatus.COMPLETED
        )
        inv_confidence = confidence
        report_confidence = confidence
        assessment = final_assessment or FinalAssessment(
            executive_summary="Investigation finalized from recorded evidence.",
            threat_assessment="See deterministic score breakdown and evidence items.",
            recommendations=["Review observed facts and containment verification status."],
        )
        report_label = "Generated incident report"

    assessment, assessment_validation_notes = validate_final_assessment(
        assessment,
        actions=actions,
        incomplete_reason=incomplete_reason,
    )
    for vnote in assessment_validation_notes:
        if vnote not in uncertainty_notes:
            uncertainty_notes.append(vnote)
    if assessment_validation_notes:
        append_investigation_step(
            conn,
            investigation_id=investigation_id,
            step_type=StepType.POLICY_DECISION,
            decision_summary=(
                f"Sanitized ungrounded or unauthorized AI assessment content ({len(assessment_validation_notes)} rule(s))."
            ),
            policy_decision="filtered",
        )

    report = build_incident_report(
        investigation_id=investigation_id,
        event=event,
        evidence_items=evidence_items,
        score_breakdown=breakdown,
        verdict=verdict,
        confidence=report_confidence,
        uncertainty_notes=uncertainty_notes,
        actions=actions,
        reasoner_mode=reasoner_mode,
        final_assessment=assessment,
        existing_report_id=existing_report.report_id if existing_report else None,
        incomplete_reason=incomplete_reason,
    )
    save_incident_report(conn, report)
    append_investigation_step(
        conn,
        investigation_id=investigation_id,
        step_type=StepType.REPORT_GENERATED,
        decision_summary=f"{report_label} '{report.report_id}' with verdict '{verdict.value}'.",
    )
    update_investigation_record(
        conn,
        investigation_id=investigation_id,
        status=inv_status,
        iteration_count=iteration_count,
        tool_call_count=tool_call_count,
        threat_score=breakdown.final_score,
        verdict=verdict,
        confidence=inv_confidence,
        error_message=incomplete_reason,
        completed=(
            (inv_status == InvestigationStatus.COMPLETED or incomplete_reason is not None)
            and not preserve_completed_at
        ),
    )
    detail = get_investigation_detail(conn, investigation_id)
    assert detail is not None
    return detail


def _extract_existing_final_assessment(inv: InvestigationResponse) -> FinalAssessment | None:
    """Copy persisted AI interpretation so report rebuilds keep original narrative state."""
    if inv.report is None:
        return None
    existing_ai = inv.report.ai_interpretation
    return FinalAssessment(
        executive_summary=existing_ai.executive_summary,
        threat_assessment=existing_ai.threat_assessment,
        recommendations=existing_ai.recommendations,
    )


def process_action_decision(
    conn: sqlite3.Connection,
    *,
    investigation_id: str,
    action_id: str,
    approve: bool,
    reviewer: str,
    decision_reason: str,
    registry: ToolRegistry | None = None,
) -> InvestigationResponse:
    """Apply a human operator approval or rejection to a pending simulated action."""
    inv = get_investigation_detail(conn, investigation_id)
    if inv is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    action = get_action_request(conn, investigation_id, action_id)
    if action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action '{action_id}' not found on investigation '{investigation_id}'.",
        )

    if action.status != ActionStatus.PENDING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action '{action_id}' is already '{action.status.value}' and cannot be modified.",
        )

    event = get_security_event_by_id(conn, inv.event_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Triggering event '{inv.event_id}' not found.",
        )
    active_registry = registry or build_default_registry()
    ctx = ToolExecutionContext(conn=conn, investigation_id=investigation_id, event=event)
    existing_assessment = _extract_existing_final_assessment(inv)
    preserved_completed_at = inv.completed_at is not None
    preserved_incomplete_reason: str | None = None
    if inv.status == InvestigationStatus.FAILED:
        preserved_incomplete_reason = (
            inv.error_message
            or "Investigation previously terminated incomplete before AI finalization."
        )

    def _sync_report_snapshot() -> InvestigationResponse:
        return _finalize_investigation_and_report(
            conn,
            investigation_id=investigation_id,
            event=event,
            reasoner_mode=inv.reasoner_mode,
            iteration_count=inv.iteration_count,
            tool_call_count=inv.tool_call_count,
            final_assessment=existing_assessment,
            incomplete_reason=preserved_incomplete_reason,
            preserve_completed_at=preserved_completed_at,
        )

    safe_reviewer = _redact_runtime_secrets(reviewer)
    safe_decision_reason = _redact_runtime_secrets(decision_reason)

    if not approve:
        update_action_request(
            conn,
            action_id=action_id,
            status=ActionStatus.REJECTED,
            reviewer=safe_reviewer,
            decision_reason=safe_decision_reason,
        )
        append_investigation_step(
            conn,
            investigation_id=investigation_id,
            step_type=StepType.APPROVAL_DECISION,
            decision_summary=f"Operator '{safe_reviewer}' rejected action '{action.tool_name}'.",
            tool_name=action.tool_name,
            approval_decision=f"rejected by {safe_reviewer}: {safe_decision_reason}",
        )
    else:
        validated_args, val_err = active_registry.validate_args(action.tool_name, action.arguments)
        spec = active_registry.get(action.tool_name)
        if val_err is not None or spec is None or validated_args is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=_redact_runtime_secrets(val_err or "Invalid stored action arguments."),
            )

        evidence_items = list_evidence_items(conn, investigation_id)
        breakdown, _, _ = compute_deterministic_score(event, evidence_items)
        emergency_active = get_emergency_stop_state(conn).enabled
        policy_eval = evaluate_simulated_action(
            conn,
            tool_name=action.tool_name,
            validated_args=validated_args,
            threat_score=breakdown.final_score,
            event=event,
            evidence_items=evidence_items,
            allow_approved_execution=True,
        )
        safe_policy_reason = _redact_runtime_secrets(policy_eval.reason)
        if policy_eval.decision == PolicyDecision.DENIED:
            if emergency_active:
                # Preserve pending_approval so the operator can reconsider once emergency stop lifts
                append_investigation_step(
                    conn,
                    investigation_id=investigation_id,
                    step_type=StepType.POLICY_DECISION,
                    decision_summary=safe_policy_reason,
                    tool_name=action.tool_name,
                    policy_decision=PolicyDecision.DENIED.value,
                    approval_decision=(
                        f"approval attempted by {safe_reviewer} while emergency stop active; "
                        "pending_approval preserved"
                    ),
                )
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=safe_policy_reason,
                )

            update_action_request(
                conn,
                action_id=action_id,
                status=ActionStatus.DENIED,
                reviewer=safe_reviewer,
                decision_reason=safe_decision_reason,
                policy_decision=PolicyDecision.DENIED,
                policy_reason=safe_policy_reason,
            )
            append_investigation_step(
                conn,
                investigation_id=investigation_id,
                step_type=StepType.POLICY_DECISION,
                decision_summary=safe_policy_reason,
                tool_name=action.tool_name,
                policy_decision=PolicyDecision.DENIED.value,
                approval_decision=f"approved by {safe_reviewer} but blocked by hard safety policy",
            )
            # Keep investigation and incident_reports synchronized without re-running tools
            _sync_report_snapshot()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=safe_policy_reason,
            )

        append_investigation_step(
            conn,
            investigation_id=investigation_id,
            step_type=StepType.APPROVAL_DECISION,
            decision_summary=f"Operator '{safe_reviewer}' approved '{action.tool_name}'.",
            tool_name=action.tool_name,
            approval_decision=f"approved by {safe_reviewer}: {safe_decision_reason}",
        )
        res = active_registry.execute_validated(
            spec,
            validated_args,
            ctx,
            allow_simulated_action=True,
        )
        if not res.success:
            err_detail = _sanitize_error_message(
                RuntimeError(res.error or "Approved action execution failed.")
            )
            update_action_request(
                conn,
                action_id=action_id,
                status=ActionStatus.FAILED,
                reviewer=safe_reviewer,
                decision_reason=safe_decision_reason,
            )
            append_investigation_step(
                conn,
                investigation_id=investigation_id,
                step_type=StepType.ERROR,
                decision_summary=f"Approved simulated action '{action.tool_name}' failed.",
                tool_name=action.tool_name,
                tool_observation={"error": err_detail},
            )
            _sync_report_snapshot()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=err_detail,
            )

        refs = _persist_tool_evidence(
            conn,
            investigation_id=investigation_id,
            event_id=event.event_id,
            evidence_drafts=res.evidence_drafts,
        )
        update_action_request(
            conn,
            action_id=action_id,
            status=ActionStatus.EXECUTED,
            reviewer=safe_reviewer,
            decision_reason=safe_decision_reason,
        )
        append_investigation_step(
            conn,
            investigation_id=investigation_id,
            step_type=StepType.TOOL_OBSERVATION,
            decision_summary=f"Executed human-approved simulated action '{action.tool_name}'.",
            tool_name=action.tool_name,
            tool_observation=_sanitize_audit_dict(res.data),
            evidence_refs=refs,
            duration_ms=res.duration_ms,
        )
        _verify_unverified_actions(
            conn,
            active_registry,
            ctx,
            event,
            action_ids={action_id} if preserved_incomplete_reason is not None else None,
        )

    return _sync_report_snapshot()
