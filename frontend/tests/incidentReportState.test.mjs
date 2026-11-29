import test from "node:test";
import assert from "node:assert/strict";
import {
  deriveIncidentReportState,
  describeReportAction,
} from "../src/components/incidentReportState.ts";

function buildBaseReport(overrides = {}) {
  return {
    report_id: "rep-test-001",
    investigation_id: "inv-test-001",
    event_id: "evt-scenario-priv-004",
    threat_score: 85,
    verdict: "inconclusive",
    confidence: 0,
    uncertainty_notes: [],
    observed_facts: {
      event: {
        event_id: "evt-scenario-priv-004",
        event_type: "privileged_account_anomaly",
        source_ip: "203.0.113.99",
        username: "secadmin",
        timestamp: "2026-11-28T10:00:00Z",
        description: "Privileged anomaly test event",
        severity: "critical",
        created_at: "2026-11-28T10:00:01Z",
      },
      evidence_items: [],
      score_breakdown: {
        base_severity_points: 70,
        factors: [],
        raw_total: 70,
        final_score: 70,
      },
      actions_taken: [],
      verification_results: [],
    },
    ai_interpretation: {
      reasoner_mode: "gemini",
      executive_summary: "Investigation completed.",
      threat_assessment: "Assessment text.",
      recommendations: ["Monitor target."],
    },
    markdown_report: "# Incident Report `rep-test-001`",
    generated_at: "2026-11-28T10:01:00Z",
    ...overrides,
  };
}

test("unestablished confidence for budget-exhausted investigation never renders 0%", () => {
  const report = buildBaseReport({
    confidence: 0.0,
    uncertainty_notes: [
      "Investigation incomplete (Maximum tool call budget exceeded (4).); no finalized AI assessment or confidence score was produced.",
    ],
    ai_interpretation: {
      reasoner_mode: "gemini",
      executive_summary:
        "Investigation incomplete before Gemini returned a final assessment (Maximum tool call budget exceeded (4).).",
      threat_assessment: "No final AI assessment was produced.",
      recommendations: ["Review manually."],
    },
    markdown_report: [
      "# Incident Report `rep-test-001`",
      "- **Completion Status:** `incomplete` (`Maximum tool call budget exceeded (4).`)",
      "- **Confidence:** Not established (investigation incomplete before AI finalization; report schema baseline `0.00`)",
      "## AI Interpretation (INCOMPLETE — Reasoner: `gemini` did not finalize)",
    ].join("\n"),
  });

  // With investigation metadata passed from InvestigationDetailPage
  const withMeta = deriveIncidentReportState(report, {
    investigationStatus: "failed",
    investigationConfidence: null,
    investigationErrorMessage: "Maximum tool call budget exceeded (4).",
  });
  assert.equal(withMeta.isIncomplete, true);
  assert.equal(withMeta.confidenceEstablished, false);
  assert.equal(withMeta.resolvedConfidence, null);
  assert.equal(withMeta.incompleteReason, "Maximum tool call budget exceeded (4).");
  assert.equal(withMeta.uncertaintyNotes.length, 1);

  // Without investigation props (standalone /report view)
  const standalone = deriveIncidentReportState(report);
  assert.equal(standalone.isIncomplete, true);
  assert.equal(standalone.confidenceEstablished, false);
  assert.equal(standalone.resolvedConfidence, null);
});

test("null, undefined, NaN, or explicit confidence_established=false yields not established", () => {
  for (const val of [null, undefined, Number.NaN]) {
    const state = deriveIncidentReportState(buildBaseReport({ confidence: val }));
    assert.equal(state.confidenceEstablished, false);
    assert.equal(state.resolvedConfidence, null);
  }

  const explicitFalse = deriveIncidentReportState(
    buildBaseReport({ confidence: 0.42, confidence_established: false }),
  );
  assert.equal(explicitFalse.confidenceEstablished, false);
  assert.equal(explicitFalse.resolvedConfidence, null);
});

test("legitimate genuine 0% confidence on completed investigation is preserved", () => {
  const report = buildBaseReport({
    verdict: "false_positive",
    confidence: 0,
    markdown_report: [
      "# Incident Report `rep-test-001`",
      "- **Completion Status:** `finalized`",
      "- **Confidence:** `0.00`",
    ].join("\n"),
  });

  const withCompletedInv = deriveIncidentReportState(report, {
    investigationStatus: "completed",
    investigationConfidence: 0,
    investigationErrorMessage: null,
  });
  assert.equal(withCompletedInv.isIncomplete, false);
  assert.equal(withCompletedInv.confidenceEstablished, true);
  assert.equal(withCompletedInv.resolvedConfidence, 0);

  const standalone = deriveIncidentReportState(report);
  assert.equal(standalone.isIncomplete, false);
  assert.equal(standalone.confidenceEstablished, true);
  assert.equal(standalone.resolvedConfidence, 0);
});

test("distinctly classifies verified, unverified, pending, denied, and failed actions", () => {
  const actions = [
    {
      action_id: "act-ver",
      investigation_id: "inv-test-001",
      tool_name: "suspend_user_account",
      target_entity: "secadmin",
      arguments: { username: "secadmin" },
      policy_decision: "requires_approval",
      policy_reason: "High impact",
      status: "verified",
      reviewer: "soc-lead",
      decision_reason: "Approved",
      verification: { user_suspended: true },
      created_at: "2026-11-28T10:00:00Z",
      updated_at: "2026-11-28T10:01:00Z",
    },
    {
      action_id: "act-unv",
      investigation_id: "inv-test-001",
      tool_name: "block_source_ip",
      target_entity: "203.0.113.99",
      arguments: { ip_address: "203.0.113.99" },
      policy_decision: "permitted",
      policy_reason: "Permitted",
      status: "executed",
      reviewer: null,
      decision_reason: null,
      verification: null,
      created_at: "2026-11-28T10:00:00Z",
      updated_at: "2026-11-28T10:01:00Z",
    },
    {
      action_id: "act-pend",
      investigation_id: "inv-test-001",
      tool_name: "revoke_user_sessions",
      target_entity: "alice",
      arguments: { username: "alice" },
      policy_decision: "requires_approval",
      policy_reason: "Needs approval",
      status: "pending_approval",
      reviewer: null,
      decision_reason: null,
      verification: null,
      created_at: "2026-11-28T10:00:00Z",
      updated_at: "2026-11-28T10:01:00Z",
    },
    {
      action_id: "act-den",
      investigation_id: "inv-test-001",
      tool_name: "block_source_ip",
      target_entity: "198.51.100.10",
      arguments: { ip_address: "198.51.100.10" },
      policy_decision: "denied",
      policy_reason: "Allowlisted infrastructure IP",
      status: "denied",
      reviewer: null,
      decision_reason: null,
      verification: null,
      created_at: "2026-11-28T10:00:00Z",
      updated_at: "2026-11-28T10:01:00Z",
    },
    {
      action_id: "act-fail",
      investigation_id: "inv-test-001",
      tool_name: "suspend_user_account",
      target_entity: "bob",
      arguments: { username: "bob" },
      policy_decision: "requires_approval",
      policy_reason: "Needs approval",
      status: "failed",
      reviewer: "soc-lead",
      decision_reason: "Approved",
      verification: null,
      created_at: "2026-11-28T10:00:00Z",
      updated_at: "2026-11-28T10:01:00Z",
    },
  ];

  const report = buildBaseReport({
    observed_facts: {
      ...buildBaseReport().observed_facts,
      actions_taken: actions,
      verification_results: [{ action_id: "act-ver", status: "verified" }],
    },
  });

  const derived = deriveIncidentReportState(report);
  assert.deepEqual(derived.actionCounts, {
    verified: 1,
    unverified: 1,
    pending: 1,
    approved: 0,
    denied: 1,
    failed: 1,
    rejected: 0,
    unknown: 0,
  });

  assert.equal(describeReportAction(actions[0], derived.verificationResults).category, "verified");
  const unv = describeReportAction(actions[1], derived.verificationResults);
  assert.equal(unv.category, "unverified");
  assert.equal(unv.badgeNote, "UNVERIFIED");
  assert.match(unv.detail, /do NOT treat as confirmed containment/i);

  assert.equal(describeReportAction(actions[2]).category, "pending");
  const den = describeReportAction(actions[3]);
  assert.equal(den.category, "denied");
  assert.match(den.detail, /Allowlisted infrastructure IP/);
  assert.equal(describeReportAction(actions[4]).category, "failed");
});

test("handles missing optional fields safely without throwing", () => {
  const sparseReport = {
    report_id: "rep-sparse",
    investigation_id: "inv-sparse",
    event_id: "evt-sparse",
    threat_score: 0,
    verdict: "inconclusive",
    confidence: undefined,
    uncertainty_notes: undefined,
    observed_facts: undefined,
    ai_interpretation: undefined,
    markdown_report: undefined,
    generated_at: "2026-11-28T10:00:00Z",
  };

  const state = deriveIncidentReportState(sparseReport);
  assert.equal(state.confidenceEstablished, false);
  assert.equal(state.resolvedConfidence, null);
  assert.deepEqual(state.uncertaintyNotes, []);
  assert.deepEqual(state.actionsTaken, []);
  assert.deepEqual(state.verificationResults, []);
  assert.deepEqual(state.recommendations, []);
  assert.equal(state.evidenceCount, 0);
  assert.equal(state.scoreFactorCount, 0);
});

test("FIX 1: authoritative completed status with genuine 0 confidence resists LLM/embedded prose", () => {
  const completedWithIncompleteProse = buildBaseReport({
    verdict: "false_positive",
    confidence: 0,
    ai_interpretation: {
      reasoner_mode: "gemini",
      executive_summary:
        "Although earlier steps noted investigation incomplete before Gemini returned a final assessment in a cited log, triage is now complete.",
      threat_assessment: "No malicious activity confirmed.",
      recommendations: ["Close alert."],
    },
    markdown_report: [
      "# Incident Report `rep-test-001`",
      "- **Completion Status:** `finalized`",
      "- **Confidence:** `0.00`",
      "**Executive Summary:** Notes quoted Confidence: Not established from unrelated prose.",
    ].join("\n"),
  });

  const completedState = deriveIncidentReportState(completedWithIncompleteProse, {
    investigationStatus: "completed",
    investigationConfidence: 0,
    investigationErrorMessage: null,
  });
  assert.equal(completedState.isIncomplete, false);
  assert.equal(completedState.confidenceEstablished, true);
  assert.equal(completedState.resolvedConfidence, 0);

  // Also test standalone report when Markdown has finalized header + embedded Confidence: Not established prose
  const standaloneCompleted = deriveIncidentReportState(completedWithIncompleteProse);
  assert.equal(standaloneCompleted.isIncomplete, false);
  assert.equal(standaloneCompleted.confidenceEstablished, true);
  assert.equal(standaloneCompleted.resolvedConfidence, 0);

  // Authoritative failed status with 0 baseline must remain incomplete and Not established
  const failedState = deriveIncidentReportState(
    buildBaseReport({ verdict: "inconclusive", confidence: 0 }),
    {
      investigationStatus: "failed",
      investigationConfidence: 0,
      investigationErrorMessage: "Max iteration limit (8) exceeded.",
    },
  );
  assert.equal(failedState.isIncomplete, true);
  assert.equal(failedState.confidenceEstablished, false);
  assert.equal(failedState.resolvedConfidence, null);
  assert.equal(failedState.incompleteReason, "Max iteration limit (8) exceeded.");

  // Awaiting approval must not be mislabeled as incomplete/budget-exhausted
  const awaitingReport = buildBaseReport({
    verdict: "escalated_for_approval",
    confidence: 0.92,
    uncertainty_notes: ["One or more high-impact simulated actions are awaiting human operator approval."],
  });
  const awaitingState = deriveIncidentReportState(awaitingReport, {
    investigationStatus: "awaiting_approval",
    investigationConfidence: 0.92,
    investigationErrorMessage: null,
  });
  assert.equal(awaitingState.isIncomplete, false);
  assert.equal(awaitingState.confidenceEstablished, true);
  assert.equal(awaitingState.resolvedConfidence, 0.92);
});

test("FIX 2 & FIX 3: approved, unknown, and verified with vs without read-back evidence", () => {
  const actions = [
    {
      action_id: "act-approved",
      tool_name: "suspend_user_account",
      target_entity: "secadmin",
      status: "approved",
      verification: null,
    },
    {
      action_id: "act-missing-status",
      tool_name: "block_source_ip",
      target_entity: "203.0.113.5",
      status: undefined,
      verification: null,
    },
    {
      action_id: "act-unexpected-status",
      tool_name: "revoke_user_sessions",
      target_entity: "dave",
      status: "mystery_state",
      verification: null,
    },
    {
      action_id: "act-verified-real",
      tool_name: "block_source_ip",
      target_entity: "203.0.113.77",
      status: "verified",
      verification: { verified_ip: "203.0.113.77", ip_blocked: true },
    },
    {
      action_id: "act-verified-no-evidence",
      tool_name: "suspend_user_account",
      target_entity: "carol",
      status: "verified",
      verification: null,
    },
  ];

  const state = deriveIncidentReportState(
    buildBaseReport({
      observed_facts: {
        ...buildBaseReport().observed_facts,
        actions_taken: actions,
        // Even if verification_results erroneously listed another entry or omitted carol's:
        verification_results: [
          { action_id: "act-verified-real", status: "verified", verification: { ip_blocked: true } },
          { action_id: "act-verified-no-evidence", status: "verified", verification: null },
        ],
      },
    }),
  );

  // Only act-verified-real has actual read-back evidence; act-verified-no-evidence must NOT count as verified
  assert.equal(state.actionCounts.verified, 1);
  assert.equal(state.actionCounts.unverified, 1);
  assert.equal(state.actionCounts.approved, 1);
  assert.equal(state.actionCounts.unknown, 2);

  const approvedDesc = describeReportAction(actions[0], state.verificationResults);
  assert.equal(approvedDesc.category, "approved");
  assert.equal(approvedDesc.hasVerificationEvidence, false);
  assert.match(approvedDesc.detail, /awaiting execution and read-back verification/i);

  for (const idx of [1, 2]) {
    const unkDesc = describeReportAction(actions[idx], state.verificationResults);
    assert.equal(unkDesc.category, "unknown");
    assert.equal(unkDesc.badgeNote, "Unknown");
    assert.equal(unkDesc.hasVerificationEvidence, false);
    assert.match(unkDesc.detail, /do not assume operator approval/i);
  }

  const realVerDesc = describeReportAction(actions[3], state.verificationResults);
  assert.equal(realVerDesc.category, "verified");
  assert.equal(realVerDesc.hasVerificationEvidence, true);
  assert.equal(realVerDesc.badgeNote, "Read-back Confirmed");

  const emptyVerDesc = describeReportAction(actions[4], state.verificationResults);
  assert.equal(emptyVerDesc.category, "unverified");
  assert.equal(emptyVerDesc.hasVerificationEvidence, false);
  assert.match(emptyVerDesc.badgeNote, /UNCONFIRMED/i);
});

test("FIX 4: null/undefined entries in actions_taken and missing action_ids never crash or collide", () => {
  const dirtyActions = [
    null,
    undefined,
    {
      action_id: undefined,
      tool_name: "block_source_ip",
      target_entity: "203.0.113.10",
      status: "executed",
      verification: null,
    },
    {
      action_id: "",
      tool_name: "revoke_user_sessions",
      target_entity: "bob",
      status: undefined,
      verification: null,
    },
  ];

  const state = deriveIncidentReportState(
    buildBaseReport({
      observed_facts: {
        ...buildBaseReport().observed_facts,
        actions_taken: dirtyActions,
      },
    }),
  );

  assert.equal(state.actionsTaken.length, 2);
  assert.equal(state.actionCounts.unverified, 1);
  assert.equal(state.actionCounts.unknown, 1);

  // Simulate exact React key construction used in IncidentReportView.tsx
  const keys = state.actionsTaken.map((act, idx) =>
    typeof act.action_id === "string" && act.action_id.trim().length > 0
      ? `${act.action_id}-${idx}`
      : `action-missing-id-${idx}`,
  );
  assert.equal(new Set(keys).size, keys.length);
  assert.deepEqual(keys, ["action-missing-id-0", "action-missing-id-1"]);
});
