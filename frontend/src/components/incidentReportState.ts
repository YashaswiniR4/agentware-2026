import type {
  ActionRequestResponse,
  ActionStatus,
  IncidentReportResponse,
  InvestigationStatus,
} from "../types/api.ts";

export interface ReportDerivationOptions {
  investigationStatus?: InvestigationStatus | null;
  investigationConfidence?: number | null;
  investigationErrorMessage?: string | null;
}

export interface ActionCounts {
  verified: number;
  unverified: number;
  pending: number;
  approved: number;
  denied: number;
  failed: number;
  rejected: number;
  unknown: number;
}

export interface DerivedReportState {
  isIncomplete: boolean;
  incompleteReason: string | null;
  confidenceEstablished: boolean;
  resolvedConfidence: number | null;
  uncertaintyNotes: string[];
  actionsTaken: ActionRequestResponse[];
  verificationResults: Record<string, unknown>[];
  evidenceCount: number;
  scoreFactorCount: number;
  recommendations: string[];
  actionCounts: ActionCounts;
}

export interface DescribedReportAction {
  category:
    | "verified"
    | "unverified"
    | "pending"
    | "approved"
    | "denied"
    | "failed"
    | "rejected"
    | "unknown";
  badgeNote: string | null;
  detail: string;
  hasVerificationEvidence: boolean;
}

function normalizeStringList(values: unknown): string[] {
  if (!Array.isArray(values)) return [];
  return values.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
}

function extractIncompleteReason(
  explicitError: string | null | undefined,
  reportReason: string | null | undefined,
  uncertaintyNotes: string[],
  markdownReport: string,
): string | null {
  if (typeof explicitError === "string" && explicitError.trim().length > 0) {
    return explicitError.trim();
  }
  if (typeof reportReason === "string" && reportReason.trim().length > 0) {
    return reportReason.trim();
  }
  for (const note of uncertaintyNotes) {
    const match = /^Investigation incomplete \((.+?)\);/i.exec(note.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  const mdMatch = /^-\s*\*\*Completion Status:\*\*\s*`?incomplete`?\s*\(`?([^`)\n]+)`?\)/im.exec(
    markdownReport,
  );
  if (mdMatch?.[1]) {
    return mdMatch[1].trim();
  }
  return null;
}

export function hasActionVerificationEvidence(
  action: ActionRequestResponse,
  verificationResults: Record<string, unknown>[] = [],
): boolean {
  if (
    action?.verification !== null &&
    action?.verification !== undefined &&
    typeof action.verification === "object" &&
    !Array.isArray(action.verification) &&
    Object.keys(action.verification).length > 0
  ) {
    return true;
  }
  if (typeof action?.action_id !== "string" || action.action_id.trim().length === 0) {
    return false;
  }
  return verificationResults.some((item) => {
    if (!item || typeof item !== "object") return false;
    if (!("action_id" in item) || item.action_id !== action.action_id) return false;
    if ("verification" in item) {
      return (
        item.verification !== null &&
        item.verification !== undefined &&
        typeof item.verification === "object" &&
        !Array.isArray(item.verification) &&
        Object.keys(item.verification as Record<string, unknown>).length > 0
      );
    }
    return true;
  });
}

export function deriveIncidentReportState(
  report: IncidentReportResponse,
  options: ReportDerivationOptions = {},
): DerivedReportState {
  const uncertaintyNotes = normalizeStringList(report?.uncertainty_notes);
  const markdownReport = typeof report?.markdown_report === "string" ? report.markdown_report : "";
  const aiSummary =
    typeof report?.ai_interpretation?.executive_summary === "string"
      ? report.ai_interpretation.executive_summary
      : "";

  const facts = report?.observed_facts;
  const rawActions = Array.isArray(facts?.actions_taken) ? facts.actions_taken : [];
  const actionsTaken = rawActions.filter(
    (item): item is ActionRequestResponse =>
      item !== null && typeof item === "object" && !Array.isArray(item),
  );
  const rawVerifications = Array.isArray(facts?.verification_results)
    ? facts.verification_results
    : [];
  const verificationResults = rawVerifications.filter(
    (item): item is Record<string, unknown> =>
      item !== null && typeof item === "object" && !Array.isArray(item),
  );
  const evidenceCount = Array.isArray(facts?.evidence_items) ? facts.evidence_items.length : 0;
  const scoreFactorCount = Array.isArray(facts?.score_breakdown?.factors)
    ? facts.score_breakdown.factors.length
    : 0;
  const recommendations = normalizeStringList(report?.ai_interpretation?.recommendations);

  const hasExplicitError =
    (typeof options.investigationErrorMessage === "string" &&
      options.investigationErrorMessage.trim().length > 0) ||
    (typeof report?.incomplete_reason === "string" && report.incomplete_reason.trim().length > 0);

  // When authoritative investigation status is completed or awaiting_approval (without errors),
  // never let LLM prose or embedded Markdown substrings misclassify it as budget-exhausted/incomplete.
  const hasAuthoritativeNonFailedStatus =
    (options.investigationStatus === "completed" ||
      options.investigationStatus === "awaiting_approval") &&
    !hasExplicitError;

  // Anchored header/list markers from reporting.py so arbitrary prose cannot false-trigger
  const hasMarkdownFinalized = /^-\s*\*\*Completion Status:\*\*\s*`?finalized`?\s*$/im.test(
    markdownReport,
  );
  const hasMarkdownIncomplete =
    /^-\s*\*\*Completion Status:\*\*\s*`?incomplete`?(?:\s*\(|$)/im.test(markdownReport) ||
    /^##\s*AI Interpretation\s*\(\s*INCOMPLETE\b/im.test(markdownReport) ||
    /^-\s*\*\*AI Finalization Incomplete:\*\*/im.test(markdownReport);

  const hasMarkdownNotEstablished = /^-\s*\*\*Confidence:\*\*\s*Not established\b/im.test(
    markdownReport,
  );

  const hasUncertaintyIncomplete = uncertaintyNotes.some(
    (note) =>
      /no finalized ai assessment or confidence score was produced/i.test(note) ||
      /^investigation incomplete\b/i.test(note.trim()),
  );

  const hasSummaryIncomplete =
    !hasMarkdownFinalized &&
    /investigation incomplete before gemini returned a final assessment/i.test(aiSummary);

  const isIncomplete = Boolean(
    options.investigationStatus === "failed" ||
      hasExplicitError ||
      (!hasAuthoritativeNonFailedStatus &&
        (hasMarkdownIncomplete || hasUncertaintyIncomplete || hasSummaryIncomplete)),
  );

  const incompleteReason = isIncomplete
    ? extractIncompleteReason(
        options.investigationErrorMessage,
        report?.incomplete_reason,
        uncertaintyNotes,
        markdownReport,
      ) ?? "Investigation stopped before the AI reasoner produced a finalized assessment."
    : null;

  const hasAuthoritativeConfidence = options.investigationConfidence !== undefined;
  const rawConfidence = hasAuthoritativeConfidence
    ? options.investigationConfidence
    : report?.confidence;

  const confidenceUnset =
    rawConfidence === null ||
    rawConfidence === undefined ||
    typeof rawConfidence !== "number" ||
    Number.isNaN(rawConfidence);

  const markdownNotEstablished =
    !hasAuthoritativeNonFailedStatus &&
    !hasAuthoritativeConfidence &&
    hasMarkdownNotEstablished;

  const confidenceExplicitlyNotEstablished =
    report?.confidence_established === false ||
    markdownNotEstablished ||
    (isIncomplete &&
      (rawConfidence === 0 ||
        options.investigationConfidence === null ||
        report?.confidence === 0));

  const confidenceEstablished = !confidenceUnset && !confidenceExplicitlyNotEstablished;
  const resolvedConfidence = confidenceEstablished ? rawConfidence : null;

  const actionCounts: ActionCounts = {
    verified: 0,
    unverified: 0,
    pending: 0,
    approved: 0,
    denied: 0,
    failed: 0,
    rejected: 0,
    unknown: 0,
  };

  for (const act of actionsTaken) {
    const status: ActionStatus | undefined = act.status;
    if (status === "verified") {
      if (hasActionVerificationEvidence(act, verificationResults)) {
        actionCounts.verified += 1;
      } else {
        // Without actual read-back verification evidence, never inflate the Verified count
        actionCounts.unverified += 1;
      }
    } else if (status === "executed") {
      actionCounts.unverified += 1;
    } else if (status === "pending_approval") {
      actionCounts.pending += 1;
    } else if (status === "approved") {
      actionCounts.approved += 1;
    } else if (status === "denied") {
      actionCounts.denied += 1;
    } else if (status === "failed") {
      actionCounts.failed += 1;
    } else if (status === "rejected") {
      actionCounts.rejected += 1;
    } else {
      actionCounts.unknown += 1;
    }
  }

  return {
    isIncomplete,
    incompleteReason,
    confidenceEstablished,
    resolvedConfidence,
    uncertaintyNotes,
    actionsTaken,
    verificationResults,
    evidenceCount,
    scoreFactorCount,
    recommendations,
    actionCounts,
  };
}

export function describeReportAction(
  action: ActionRequestResponse,
  verificationResults: Record<string, unknown>[] = [],
): DescribedReportAction {
  if (!action || typeof action !== "object") {
    return {
      category: "unknown",
      badgeNote: "Unknown",
      detail: "Action record is missing or malformed; status cannot be verified.",
      hasVerificationEvidence: false,
    };
  }

  const hasVerificationEvidence = hasActionVerificationEvidence(action, verificationResults);

  if (action.status === "verified") {
    if (hasVerificationEvidence) {
      return {
        category: "verified",
        badgeNote: "Read-back Confirmed",
        detail: "Verified via SQLite containment read-back evidence.",
        hasVerificationEvidence: true,
      };
    }
    return {
      category: "unverified",
      badgeNote: "UNCONFIRMED (No Read-Back)",
      detail:
        "Action status is 'verified' without supporting read-back verification evidence; treat as unconfirmed.",
      hasVerificationEvidence: false,
    };
  }

  if (action.status === "executed") {
    return {
      category: "unverified",
      badgeNote: "UNVERIFIED",
      detail:
        "Executed without completed target verification; do NOT treat as confirmed containment.",
      hasVerificationEvidence: false,
    };
  }

  if (action.status === "pending_approval") {
    return {
      category: "pending",
      badgeNote: null,
      detail: "Awaiting human operator approval before simulated execution.",
      hasVerificationEvidence: false,
    };
  }

  if (action.status === "approved") {
    return {
      category: "approved",
      badgeNote: "Awaiting Verification",
      detail:
        "Approved by human operator; awaiting execution and read-back verification (not yet confirmed contained).",
      hasVerificationEvidence: false,
    };
  }

  if (action.status === "denied") {
    const reason =
      typeof action.policy_reason === "string" && action.policy_reason.trim().length > 0
        ? action.policy_reason.trim()
        : null;
    return {
      category: "denied",
      badgeNote: null,
      detail: reason
        ? `Blocked by safety policy gate: ${reason}`
        : "Blocked by safety policy gate; action was not executed.",
      hasVerificationEvidence: false,
    };
  }

  if (action.status === "failed") {
    return {
      category: "failed",
      badgeNote: null,
      detail: "Simulated action execution failed; containment was not applied.",
      hasVerificationEvidence: false,
    };
  }

  if (action.status === "rejected") {
    const reviewerNote =
      typeof action.reviewer === "string" && action.reviewer.trim().length > 0
        ? ` by ${action.reviewer.trim()}`
        : "";
    return {
      category: "rejected",
      badgeNote: null,
      detail: `Declined by human operator${reviewerNote}; action was not executed.`,
      hasVerificationEvidence: false,
    };
  }

  return {
    category: "unknown",
    badgeNote: "Unknown",
    detail:
      "Action status is missing or unrecognized; do not assume operator approval, execution, or containment.",
    hasVerificationEvidence: false,
  };
}
