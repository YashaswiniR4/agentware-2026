import { useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  FileText,
  Layers,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { ActionStatus, IncidentReportResponse, InvestigationStatus } from "../types/api.ts";
import { deriveIncidentReportState, describeReportAction } from "./incidentReportState.ts";
import { ActionStatusBadge, VerdictBadge } from "./StatusBadges";
import { ConfidenceMeter, SegmentedScoreBar } from "./ThreatScoreVisuals";

export interface IncidentReportViewProps {
  report: IncidentReportResponse;
  investigationStatus?: InvestigationStatus | null;
  investigationConfidence?: number | null;
  investigationErrorMessage?: string | null;
}

export function IncidentReportView({
  report,
  investigationStatus,
  investigationConfidence,
  investigationErrorMessage,
}: IncidentReportViewProps) {
  const [viewMode, setViewMode] = useState<"structured" | "markdown">("structured");
  const [copied, setCopied] = useState(false);

  const state = deriveIncidentReportState(report, {
    investigationStatus,
    investigationConfidence,
    investigationErrorMessage,
  });

  const markdownReport = typeof report?.markdown_report === "string" ? report.markdown_report : "";
  const facts = report?.observed_facts;
  const eventInfo = facts?.event;
  const ai = report?.ai_interpretation;
  const verifiedCount = state.actionCounts.verified;

  async function handleCopyMarkdown() {
    if (!markdownReport) return;
    try {
      await navigator.clipboard.writeText(markdownReport);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored if clipboard permission unavailable
    }
  }

  const actionStatusSummaryItems: {
    label: string;
    count: number;
    classes: string;
  }[] = [
    {
      label: "Verified",
      count: state.actionCounts.verified,
      classes: "border-emerald-500/35 bg-emerald-500/12 text-emerald-300",
    },
    {
      label: "Unverified",
      count: state.actionCounts.unverified,
      classes: "border-amber-500/45 bg-amber-500/15 text-amber-200",
    },
    {
      label: "Pending Approval",
      count: state.actionCounts.pending,
      classes: "border-amber-500/40 bg-amber-500/12 text-amber-200",
    },
    {
      label: "Approved",
      count: state.actionCounts.approved,
      classes: "border-cyan-500/35 bg-cyan-500/12 text-cyan-300",
    },
    {
      label: "Denied",
      count: state.actionCounts.denied,
      classes: "border-rose-500/35 bg-rose-500/12 text-rose-300",
    },
    {
      label: "Failed",
      count: state.actionCounts.failed,
      classes: "border-rose-500/45 bg-rose-500/18 text-rose-200",
    },
    {
      label: "Rejected",
      count: state.actionCounts.rejected,
      classes: "border-slate-600/60 bg-slate-800 text-slate-300",
    },
    {
      label: "Unknown",
      count: state.actionCounts.unknown,
      classes: "border-slate-600/70 bg-slate-800/80 text-slate-300",
    },
  ].filter((item) => item.count > 0);

  return (
    <section className="soc-panel rounded-2xl p-5">
      {/* Report command header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            {state.isIncomplete ? (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/45 bg-amber-500/12 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-200">
                <AlertTriangle className="h-3 w-3 text-amber-300" />
                Incomplete Incident Report
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                <FileText className="h-3 w-3" />
                Structured Incident Report
              </span>
            )}
            <code className="font-mono text-[11px] text-slate-400">
              {report?.report_id ?? "unavailable"}
            </code>
          </div>
          <div className="flex flex-wrap items-center gap-4 pt-1">
            <VerdictBadge verdict={report?.verdict ?? null} />
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>Threat Score:</span>
              <SegmentedScoreBar
                score={typeof report?.threat_score === "number" ? report.threat_score : null}
              />
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>Confidence:</span>
              {state.confidenceEstablished && state.resolvedConfidence !== null ? (
                <ConfidenceMeter confidence={state.resolvedConfidence} />
              ) : (
                <span
                  className="inline-flex items-center rounded-md border border-amber-500/40 bg-amber-500/12 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-200"
                  title="Confidence was not established because no finalized AI assessment completed."
                >
                  Not established
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
            <button
              type="button"
              onClick={() => setViewMode("structured")}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                viewMode === "structured"
                  ? "bg-cyan-500/15 text-cyan-200"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Layers className="h-3.5 w-3.5" />
              Structured View
            </button>
            <button
              type="button"
              onClick={() => setViewMode("markdown")}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                viewMode === "markdown"
                  ? "bg-cyan-500/15 text-cyan-200"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5" />
              Raw Markdown
            </button>
          </div>

          <button
            type="button"
            disabled={!markdownReport}
            onClick={handleCopyMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-45"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy Markdown
              </>
            )}
          </button>
        </div>
      </div>

      {viewMode === "markdown" ? (
        <div className="mt-4">
          <pre className="max-h-[38rem] overflow-auto rounded-xl border border-slate-800 bg-slate-950/95 p-4 font-mono text-xs leading-relaxed text-slate-200 whitespace-pre-wrap">
            {markdownReport || "Raw Markdown report content is unavailable."}
          </pre>
        </div>
      ) : (
        <div className="mt-5 space-y-5">
          {state.isIncomplete && (
            <div
              role="alert"
              className="flex items-start gap-3 rounded-xl border border-amber-500/45 bg-gradient-to-r from-amber-950/50 via-rose-950/25 to-slate-900/90 p-4 text-xs"
            >
              <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-amber-500/45 bg-amber-500/15 text-amber-300">
                <ShieldAlert className="h-4 w-4" />
              </div>
              <div className="space-y-1">
                <h4 className="text-sm font-semibold text-amber-100">
                  Incomplete Investigation — Conclusions Remain Uncertain
                </h4>
                <p className="leading-relaxed text-amber-200/90">
                  {state.incompleteReason} Only deterministic telemetry, rule scoring, and
                  persisted action records are confirmed below; AI confidence is{" "}
                  <strong className="font-semibold text-amber-100">Not established</strong> and
                  unverified actions must not be treated as confirmed containment.
                </p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Observed Facts (Deterministic & Verified State) */}
            <div className="rounded-xl border border-cyan-500/30 bg-[#080e1d]/95 p-4">
              <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-cyan-400" />
                  <h4 className="text-sm font-semibold text-cyan-100">
                    Observed Facts &amp; Verified State
                  </h4>
                </div>
                <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                  Deterministic
                </span>
              </div>

              <div className="mt-4 space-y-4 text-xs">
                <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-3">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Triggering Security Event
                  </div>
                  {eventInfo ? (
                    <>
                      <div className="mt-1.5 grid grid-cols-2 gap-2">
                        <div>
                          <span className="text-slate-500">Type: </span>
                          <span className="font-mono text-slate-200">
                            {eventInfo.event_type ?? "unknown"}
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-500">User: </span>
                          <span className="font-mono text-slate-200">
                            {eventInfo.username ?? "unknown"}
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-500">Source IP: </span>
                          <span className="font-mono text-cyan-300">
                            {eventInfo.source_ip ?? "unknown"}
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-500">Severity: </span>
                          <span className="font-mono uppercase text-slate-200">
                            {eventInfo.severity ?? "unknown"}
                          </span>
                        </div>
                      </div>
                      <p className="mt-2 text-slate-300">
                        {eventInfo.description ?? "No event description recorded."}
                      </p>
                    </>
                  ) : (
                    <p className="mt-1.5 text-slate-400">
                      Triggering event metadata unavailable in this report snapshot.
                    </p>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                    <div className="text-[10px] uppercase text-slate-500">Evidence</div>
                    <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                      {state.evidenceCount}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                    <div className="text-[10px] uppercase text-slate-500">Score Rules</div>
                    <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                      {state.scoreFactorCount}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                    <div className="text-[10px] uppercase text-slate-500">Actions</div>
                    <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                      {state.actionsTaken.length}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                    <div className="text-[10px] uppercase text-slate-500">Verified</div>
                    <div
                      className={`mt-0.5 font-mono text-sm font-semibold ${
                        verifiedCount > 0
                          ? "text-emerald-300"
                          : state.actionCounts.unverified > 0
                          ? "text-amber-300"
                          : "text-slate-300"
                      }`}
                    >
                      {verifiedCount}
                    </div>
                  </div>
                </div>

                <div>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Containment &amp; Response Actions
                    </span>
                    {actionStatusSummaryItems.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        {actionStatusSummaryItems.map((item) => (
                          <span
                            key={item.label}
                            className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${item.classes}`}
                          >
                            {item.count} {item.label}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {state.actionsTaken.length === 0 ? (
                    <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 text-slate-400">
                      No containment actions were recorded for this incident.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {state.actionsTaken.map((act, idx) => {
                        const described = describeReportAction(act, state.verificationResults);
                        const actionKey =
                          typeof act.action_id === "string" && act.action_id.trim().length > 0
                            ? `${act.action_id}-${idx}`
                            : `action-missing-id-${idx}`;
                        const badgeStatus = (
                          typeof act.status === "string" && act.status.trim().length > 0
                            ? act.status
                            : "unknown"
                        ) as ActionStatus;
                        return (
                          <div
                            key={actionKey}
                            className={`rounded-lg border px-3 py-2.5 ${
                              described.category === "unverified"
                                ? "border-amber-500/40 bg-amber-950/15"
                                : described.category === "denied" || described.category === "failed"
                                ? "border-rose-500/35 bg-rose-950/12"
                                : described.category === "verified"
                                ? "border-emerald-500/30 bg-emerald-950/10"
                                : described.category === "approved"
                                ? "border-cyan-500/30 bg-cyan-950/10"
                                : "border-slate-800/80 bg-slate-900/60"
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <code className="font-mono text-cyan-300">
                                  {act.tool_name ?? "unknown_tool"}
                                </code>
                                <span className="mx-1.5 text-slate-600">&rarr;</span>
                                <code className="font-mono text-slate-200">
                                  {act.target_entity ?? "unknown_target"}
                                </code>
                              </div>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <ActionStatusBadge status={badgeStatus} />
                                {described.badgeNote && (
                                  <span
                                    className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                      described.category === "unverified"
                                        ? "border-amber-500/50 bg-amber-500/20 text-amber-200"
                                        : described.category === "verified"
                                        ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                                        : described.category === "approved"
                                        ? "border-cyan-500/35 bg-cyan-500/12 text-cyan-300"
                                        : "border-slate-600/60 bg-slate-800 text-slate-300"
                                    }`}
                                  >
                                    {described.hasVerificationEvidence && (
                                      <CheckCircle2 className="h-3 w-3" />
                                    )}
                                    {described.badgeNote}
                                  </span>
                                )}
                              </div>
                            </div>
                            <p
                              className={`mt-1.5 text-[11px] leading-relaxed ${
                                described.category === "unverified"
                                  ? "text-amber-200/90"
                                  : described.category === "denied" || described.category === "failed"
                                  ? "text-rose-200/90"
                                  : "text-slate-400"
                              }`}
                            >
                              {described.detail}
                            </p>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {state.uncertaintyNotes.length > 0 && (
                  <div className="rounded-xl border border-amber-500/35 bg-amber-500/8 p-3.5">
                    <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                      <AlertCircle className="h-4 w-4 text-amber-400" />
                      Confidence &amp; Uncertainty Notes ({state.uncertaintyNotes.length})
                    </div>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-amber-100/90">
                      {state.uncertaintyNotes.map((note, idx) => (
                        <li key={idx} className="leading-relaxed">
                          {note}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>

            {/* AI Interpretation (Advisory Narrative Only) */}
            <div className="rounded-xl border border-violet-500/30 bg-[#0b0d20]/95 p-4">
              <div className="flex items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <Bot className="h-4 w-4 text-violet-400" />
                  <h4 className="text-sm font-semibold text-violet-100">AI Interpretation</h4>
                </div>
                {state.isIncomplete ? (
                  <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] uppercase text-amber-200">
                    Incomplete &middot; {ai?.reasoner_mode ?? "unknown"}
                  </span>
                ) : (
                  <span className="rounded border border-violet-500/35 bg-violet-500/12 px-2 py-0.5 font-mono text-[10px] uppercase text-violet-300">
                    Advisory Only &middot; {ai?.reasoner_mode ?? "unknown"}
                  </span>
                )}
              </div>

              <div className="mt-4 space-y-4 text-xs">
                {state.isIncomplete ? (
                  <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-[11px] leading-relaxed text-amber-200/95">
                    Reasoner did not finalize this investigation. No completed AI conclusion or
                    confidence score was generated; review observed facts and uncertainty notes.
                  </div>
                ) : (
                  <div className="rounded-lg border border-violet-500/25 bg-violet-500/8 p-3 text-[11px] leading-relaxed text-violet-200/90">
                    Narrative synthesis generated from observed tool outputs. Advisory only — threat
                    scoring, policy gates, and containment verification remain deterministic.
                  </div>
                )}

                <div>
                  <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Executive Summary
                  </div>
                  <p className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-3 leading-relaxed text-slate-200">
                    {ai?.executive_summary ?? "No executive summary recorded."}
                  </p>
                </div>

                <div>
                  <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Threat Assessment
                  </div>
                  <p className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-3 leading-relaxed text-slate-300">
                    {ai?.threat_assessment ?? "No qualitative threat assessment recorded."}
                  </p>
                </div>

                <div>
                  <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Recommended Next Steps ({state.recommendations.length})
                  </div>
                  {state.recommendations.length === 0 ? (
                    <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 text-slate-400">
                      No follow-up recommendations provided.
                    </div>
                  ) : (
                    <ol className="space-y-1.5">
                      {state.recommendations.map((rec, idx) => (
                        <li
                          key={idx}
                          className="flex items-start gap-2.5 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2 text-slate-200"
                        >
                          <span className="mt-0.5 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-violet-500/20 font-mono text-[10px] font-semibold text-violet-300">
                            {idx + 1}
                          </span>
                          <span className="leading-relaxed">{rec}</span>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
