import { useState } from "react";
import {
  Bot,
  Check,
  Copy,
  FileCode2,
  FileText,
  Layers,
  ShieldCheck,
} from "lucide-react";
import type { IncidentReportResponse } from "../types/api";
import { ActionStatusBadge, VerdictBadge } from "./StatusBadges";
import { ConfidenceMeter, SegmentedScoreBar } from "./ThreatScoreVisuals";

export function IncidentReportView({ report }: { report: IncidentReportResponse }) {
  const [viewMode, setViewMode] = useState<"structured" | "markdown">("structured");
  const [copied, setCopied] = useState(false);

  async function handleCopyMarkdown() {
    try {
      await navigator.clipboard.writeText(report.markdown_report);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored if clipboard permission unavailable
    }
  }

  const { observed_facts: facts, ai_interpretation: ai } = report;

  return (
    <section className="soc-panel rounded-2xl p-5">
      {/* Report command header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
              <FileText className="h-3 w-3" />
              Structured Incident Report
            </span>
            <code className="font-mono text-[11px] text-slate-400">{report.report_id}</code>
          </div>
          <div className="flex flex-wrap items-center gap-4 pt-1">
            <VerdictBadge verdict={report.verdict} />
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>Threat Score:</span>
              <SegmentedScoreBar score={report.threat_score} />
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>Confidence:</span>
              <ConfidenceMeter confidence={report.confidence} />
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
            onClick={handleCopyMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200"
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
            {report.markdown_report}
          </pre>
        </div>
      ) : (
        <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-2">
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
                <div className="mt-1.5 grid grid-cols-2 gap-2">
                  <div>
                    <span className="text-slate-500">Type: </span>
                    <span className="font-mono text-slate-200">{facts.event.event_type}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">User: </span>
                    <span className="font-mono text-slate-200">{facts.event.username}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Source IP: </span>
                    <span className="font-mono text-cyan-300">{facts.event.source_ip}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Severity: </span>
                    <span className="font-mono uppercase text-slate-200">
                      {facts.event.severity}
                    </span>
                  </div>
                </div>
                <p className="mt-2 text-slate-300">{facts.event.description}</p>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                  <div className="text-[10px] uppercase text-slate-500">Evidence</div>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                    {facts.evidence_items.length}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                  <div className="text-[10px] uppercase text-slate-500">Score Rules</div>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                    {facts.score_breakdown.factors.length}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5 text-center">
                  <div className="text-[10px] uppercase text-slate-500">Actions</div>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                    {facts.actions_taken.length}
                  </div>
                </div>
              </div>

              <div>
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Recorded Containment &amp; Response Actions
                </div>
                {facts.actions_taken.length === 0 ? (
                  <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 text-slate-400">
                    No containment actions were recorded for this incident.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {facts.actions_taken.map((act) => (
                      <div
                        key={act.action_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2"
                      >
                        <div>
                          <code className="font-mono text-cyan-300">{act.tool_name}</code>
                          <span className="mx-1.5 text-slate-600">&rarr;</span>
                          <code className="font-mono text-slate-200">{act.target_entity}</code>
                        </div>
                        <ActionStatusBadge status={act.status} />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* AI Interpretation (Advisory Narrative Only) */}
          <div className="rounded-xl border border-violet-500/30 bg-[#0b0d20]/95 p-4">
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-violet-400" />
                <h4 className="text-sm font-semibold text-violet-100">
                  AI Interpretation
                </h4>
              </div>
              <span className="rounded border border-violet-500/35 bg-violet-500/12 px-2 py-0.5 font-mono text-[10px] uppercase text-violet-300">
                Advisory Only &middot; {ai.reasoner_mode}
              </span>
            </div>

            <div className="mt-4 space-y-4 text-xs">
              <div className="rounded-lg border border-violet-500/25 bg-violet-500/8 p-3 text-[11px] leading-relaxed text-violet-200/90">
                Narrative synthesis generated from observed tool outputs. Advisory only — threat
                scoring, policy gates, and containment verification remain deterministic.
              </div>

              <div>
                <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Executive Summary
                </div>
                <p className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-3 leading-relaxed text-slate-200">
                  {ai.executive_summary}
                </p>
              </div>

              <div>
                <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Threat Assessment
                </div>
                <p className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-3 leading-relaxed text-slate-300">
                  {ai.threat_assessment}
                </p>
              </div>

              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Recommended Next Steps ({ai.recommendations.length})
                </div>
                {ai.recommendations.length === 0 ? (
                  <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 text-slate-400">
                    No follow-up recommendations provided.
                  </div>
                ) : (
                  <ol className="space-y-1.5">
                    {ai.recommendations.map((rec, idx) => (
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
      )}
    </section>
  );
}
