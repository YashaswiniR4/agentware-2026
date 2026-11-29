import { AlertCircle, Calculator, CheckCircle2 } from "lucide-react";
import type { ScoreBreakdown } from "../types/api";
import { ConfidenceMeter, ThreatScoreGauge } from "./ThreatScoreVisuals";

interface ScoreBreakdownCardProps {
  scoreBreakdown: ScoreBreakdown;
  uncertaintyNotes?: string[];
  confidence?: number | null;
}

export function ScoreBreakdownCard({
  scoreBreakdown,
  uncertaintyNotes = [],
  confidence = null,
}: ScoreBreakdownCardProps) {
  return (
    <section className="soc-panel rounded-2xl p-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div className="space-y-1">
          <div className="inline-flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
              <Calculator className="h-3 w-3" />
              Deterministic Scoring Engine
            </span>
            {confidence !== null && (
              <span className="inline-flex items-center gap-2 rounded-md border border-slate-800 bg-slate-900/80 px-2 py-0.5 text-[11px] text-slate-300">
                <span className="text-slate-400">Confidence:</span>
                <ConfidenceMeter confidence={confidence} />
              </span>
            )}
          </div>
          <h3 className="text-base font-semibold text-slate-100">
            Rule-Driven Threat Score Breakdown
          </h3>
          <p className="text-xs text-slate-400">
            Computed deterministically by backend scoring rules from initial event severity and
            corroborated evidence items — independent of AI narrative prose.
          </p>
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left column: Radial gauge + summary baseline */}
        <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800/80 bg-[#080d1a]/80 p-5 lg:col-span-4">
          <ThreatScoreGauge score={scoreBreakdown.final_score} caption="Final Clamped Score" />

          <div className="mt-4 grid w-full grid-cols-2 gap-2 border-t border-slate-800/80 pt-3 text-center">
            <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 px-2.5 py-2">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Base Event</div>
              <div className="mt-0.5 font-mono text-sm font-semibold text-cyan-300">
                +{scoreBreakdown.base_severity_points} pts
              </div>
            </div>
            <div className="rounded-lg border border-slate-800/80 bg-slate-900/60 px-2.5 py-2">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Raw Total</div>
              <div className="mt-0.5 font-mono text-sm font-semibold text-slate-200">
                {scoreBreakdown.raw_total} pts
              </div>
            </div>
          </div>
        </div>

        {/* Right column: Factor rules table + uncertainty notes */}
        <div className="flex flex-col justify-between space-y-4 lg:col-span-8">
          <div className="overflow-hidden rounded-xl border border-slate-800/80 bg-[#080d1a]/70">
            <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/70 px-4 py-2.5">
              <span className="text-xs font-semibold text-slate-200">
                Triggered Scoring Rules ({scoreBreakdown.factors.length})
              </span>
              <span className="font-mono text-[11px] text-slate-400">0–100 bounded scale</span>
            </div>

            {scoreBreakdown.factors.length === 0 ? (
              <div className="flex items-center gap-2 px-4 py-6 text-xs text-slate-400">
                <CheckCircle2 className="h-4 w-4 text-slate-500" />
                No additional positive or mitigating evidence rules applied beyond base event severity.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-[10px] uppercase tracking-wider text-slate-500">
                      <th className="px-4 py-2.5 font-semibold">Rule ID</th>
                      <th className="px-4 py-2.5 font-semibold">Evidence Basis</th>
                      <th className="px-4 py-2.5 font-semibold">Refs</th>
                      <th className="px-4 py-2.5 text-right font-semibold">Delta</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {scoreBreakdown.factors.map((factor, idx) => {
                      const isMitigating = factor.points < 0;
                      const isPositive = factor.points > 0;
                      return (
                        <tr
                          key={`${factor.rule_id}-${idx}`}
                          className="transition-colors hover:bg-slate-900/60"
                        >
                          <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-cyan-300">
                            {factor.rule_id}
                          </td>
                          <td className="px-4 py-2.5 text-slate-300">{factor.description}</td>
                          <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">
                            {factor.evidence_refs.length > 0
                              ? `${factor.evidence_refs.length} item${factor.evidence_refs.length > 1 ? "s" : ""}`
                              : "event"}
                          </td>
                          <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono font-semibold">
                            <span
                              className={`inline-flex rounded px-1.5 py-0.5 text-[11px] ${
                                isPositive
                                  ? "bg-orange-500/15 text-orange-300"
                                  : isMitigating
                                  ? "bg-emerald-500/15 text-emerald-300"
                                  : "bg-slate-800 text-slate-400"
                              }`}
                            >
                              {factor.points > 0 ? `+${factor.points}` : factor.points}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {uncertaintyNotes.length > 0 && (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/8 p-3.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                <AlertCircle className="h-4 w-4 text-amber-400" />
                Confidence &amp; Evidence Coverage Caveats ({uncertaintyNotes.length})
              </div>
              <ul className="mt-2 space-y-1 pl-6 text-xs text-amber-100/90 list-disc">
                {uncertaintyNotes.map((note, idx) => (
                  <li key={idx} className="leading-relaxed">
                    {note}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
