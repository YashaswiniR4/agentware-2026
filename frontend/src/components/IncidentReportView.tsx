import { useState } from "react";
import { Bot, Check, Copy, FileCheck2, FileText } from "lucide-react";
import type { IncidentReportResponse } from "../types/api";
import { EmptyPanel } from "./StateFeedback";
import { ActionStatusBadge, SeverityBadge, VerdictBadge } from "./StatusBadges";

export function IncidentReportView({
  report,
}: {
  report: IncidentReportResponse | null;
}) {
  const [showMarkdown, setShowMarkdown] = useState(false);
  const [copied, setCopied] = useState(false);

  if (!report) {
    return (
      <EmptyPanel
        title="Incident report not yet generated"
        description="Reports are generated when the investigation completes or enters awaiting_approval."
      />
    );
  }

  const handleCopyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(report.markdown_report);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <FileText className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              Auditable Incident Report{" "}
              <code className="font-mono text-cyan-300">{report.report_id}</code>
            </h3>
            <VerdictBadge verdict={report.verdict} />
          </div>
          <p className="mt-1 font-mono text-xs text-slate-400">
            Generated: {new Date(report.generated_at).toLocaleString()} | Score:{" "}
            {report.threat_score}/100 | Confidence: {Math.round(report.confidence * 100)}%
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowMarkdown((v) => !v)}
            className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {showMarkdown ? "Structured View" : "Markdown View"}
          </button>
          <button
            type="button"
            onClick={() => void handleCopyMarkdown()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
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

      {showMarkdown ? (
        <pre className="max-h-[600px] overflow-auto whitespace-pre-wrap rounded-xl border border-slate-800 bg-slate-950 p-5 font-mono text-xs leading-relaxed text-slate-200">
          {report.markdown_report}
        </pre>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Strictly Factual Section */}
          <section className="rounded-xl border border-emerald-800/50 bg-slate-900/70 p-5">
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <FileCheck2 className="h-4 w-4 text-emerald-400" />
              <div>
                <h4 className="text-sm font-semibold text-emerald-200">
                  Observed Facts (Deterministic Telemetry & Audit)
                </h4>
                <p className="text-[11px] text-slate-400">
                  Verified database records only; cannot be altered by LLM output.
                </p>
              </div>
            </div>

            <div className="mt-4 space-y-4 text-xs">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p className="font-semibold text-slate-200">Triggering Security Event</p>
                <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[11px] text-slate-300">
                  <span>ID: {report.observed_facts.event.event_id}</span>
                  <span>Type: {report.observed_facts.event.event_type}</span>
                  <span>User: {report.observed_facts.event.username}</span>
                  <span>IP: {report.observed_facts.event.source_ip}</span>
                </div>
                <div className="mt-2 flex items-center gap-2">
                  <SeverityBadge severity={report.observed_facts.event.severity} />
                  <span className="text-slate-300">
                    {report.observed_facts.event.description}
                  </span>
                </div>
              </div>

              <div>
                <p className="font-semibold text-slate-200">
                  Evidence Summary ({report.observed_facts.evidence_items.length} items)
                </p>
                <ul className="mt-1.5 space-y-1.5">
                  {report.observed_facts.evidence_items.map((ev) => (
                    <li
                      key={ev.evidence_id}
                      className="rounded border border-slate-800 bg-slate-950/60 px-2.5 py-1.5 font-mono text-[11px] text-slate-300"
                    >
                      <span className="text-cyan-300">{ev.evidence_id}</span> [{ev.source_tool}]{" "}
                      {ev.classification}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <p className="font-semibold text-slate-200">
                  Actions & Verification ({report.observed_facts.actions_taken.length})
                </p>
                {report.observed_facts.actions_taken.length === 0 ? (
                  <p className="mt-1 text-slate-400">No simulated actions were executed.</p>
                ) : (
                  <ul className="mt-1.5 space-y-1.5">
                    {report.observed_facts.actions_taken.map((act) => (
                      <li
                        key={act.action_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950/60 px-2.5 py-1.5"
                      >
                        <span className="font-mono text-[11px] text-slate-200">
                          {act.tool_name} ({act.target_entity})
                        </span>
                        <ActionStatusBadge status={act.status} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </section>

          {/* Clearly Labeled AI Interpretation Section */}
          <section className="rounded-xl border border-cyan-800/50 bg-slate-900/70 p-5">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-cyan-400" />
                <div>
                  <h4 className="text-sm font-semibold text-cyan-200">
                    AI Interpretation (Advisory Narrative Only)
                  </h4>
                  <p className="text-[11px] text-slate-400">
                    Generated by reasoner{" "}
                    <code className="font-mono text-cyan-300">
                      {report.ai_interpretation.reasoner_mode}
                    </code>
                    ; advisory only.
                  </p>
                </div>
              </div>
            </div>

            <div className="mt-4 space-y-4 text-xs leading-relaxed text-slate-200">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Executive Summary
                </p>
                <p className="mt-1 text-slate-100">
                  {report.ai_interpretation.executive_summary}
                </p>
              </div>

              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Threat Assessment
                </p>
                <p className="mt-1 text-slate-300">
                  {report.ai_interpretation.threat_assessment}
                </p>
              </div>

              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Recommendations
                </p>
                <ul className="mt-1.5 list-disc space-y-1 pl-5 text-slate-300">
                  {report.ai_interpretation.recommendations.map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>

              {report.uncertainty_notes.length > 0 && (
                <div className="rounded-lg border border-amber-700/50 bg-amber-950/30 p-3">
                  <p className="font-semibold text-amber-300">Uncertainty Notes</p>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-amber-200/90">
                    {report.uncertainty_notes.map((n, idx) => (
                      <li key={idx}>{n}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
