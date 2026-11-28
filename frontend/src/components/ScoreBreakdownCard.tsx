import { AlertCircle, Calculator } from "lucide-react";
import type { ScoreBreakdown } from "../types/api";

export function ScoreBreakdownCard({
  scoreBreakdown,
  confidence,
  uncertaintyNotes,
}: {
  scoreBreakdown: ScoreBreakdown | null;
  confidence: number | null;
  uncertaintyNotes: string[];
}) {
  if (!scoreBreakdown) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <Calculator className="h-4 w-4 text-cyan-400" />
          Deterministic Threat Scoring
        </h3>
        <p className="mt-2 text-xs text-slate-400">
          Score breakdown is not yet available for this investigation.
        </p>
      </div>
    );
  }

  const scoreColor =
    scoreBreakdown.final_score >= 80
      ? "text-rose-400"
      : scoreBreakdown.final_score >= 55
        ? "text-orange-400"
        : scoreBreakdown.final_score >= 25
          ? "text-amber-300"
          : "text-emerald-400";

  const barColor =
    scoreBreakdown.final_score >= 80
      ? "bg-rose-500"
      : scoreBreakdown.final_score >= 55
        ? "bg-orange-500"
        : scoreBreakdown.final_score >= 25
          ? "bg-amber-400"
          : "bg-emerald-500";

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Calculator className="h-4 w-4 text-cyan-400" />
            Deterministic Threat Scoring
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Computed by backend rubric from triggering event and deduplicated evidence
            (independent of LLM output).
          </p>
        </div>
        <div className="flex items-baseline gap-4">
          <div className="text-right">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">Threat Score</p>
            <p className={`font-mono text-2xl font-bold ${scoreColor}`}>
              {scoreBreakdown.final_score}
              <span className="text-sm font-normal text-slate-500">/100</span>
            </p>
          </div>
          {confidence !== null && (
            <div className="text-right">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Confidence</p>
              <p className="font-mono text-xl font-semibold text-cyan-300">
                {Math.round(confidence * 100)}%
              </p>
            </div>
          )}
        </div>
      </div>

      <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full transition-all ${barColor}`}
          style={{ width: `${scoreBreakdown.final_score}%` }}
        />
      </div>

      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-2 pr-3">Rule / Factor</th>
              <th className="py-2 pr-3">Description</th>
              <th className="py-2 pr-3">Evidence Refs</th>
              <th className="py-2 text-right">Points</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            <tr>
              <td className="py-2 pr-3 font-mono text-slate-300">EVENT_BASE_SEVERITY</td>
              <td className="py-2 pr-3 text-slate-300">Baseline from triggering event severity</td>
              <td className="py-2 pr-3 font-mono text-slate-500">trigger</td>
              <td className="py-2 text-right font-mono font-semibold text-slate-200">
                +{scoreBreakdown.base_severity_points}
              </td>
            </tr>
            {scoreBreakdown.factors.map((f) => (
              <tr key={f.rule_id}>
                <td className="py-2 pr-3 font-mono text-cyan-300">{f.rule_id}</td>
                <td className="py-2 pr-3 text-slate-300">{f.description}</td>
                <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                  {f.evidence_refs.length > 0 ? f.evidence_refs.join(", ") : "—"}
                </td>
                <td
                  className={`py-2 text-right font-mono font-semibold ${
                    f.points >= 0 ? "text-rose-300" : "text-emerald-300"
                  }`}
                >
                  {f.points >= 0 ? `+${f.points}` : f.points}
                </td>
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr className="border-t border-slate-700 text-slate-200">
              <td colSpan={3} className="py-2 pr-3 text-right text-xs font-medium">
                Raw total ({scoreBreakdown.raw_total}) clamped to 0–100:
              </td>
              <td className="py-2 text-right font-mono font-bold text-slate-100">
                {scoreBreakdown.final_score}
              </td>
            </tr>
          </tfoot>
        </table>
      </div>

      {uncertaintyNotes.length > 0 && (
        <div className="mt-4 rounded-lg border border-amber-700/50 bg-amber-950/30 p-3">
          <p className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
            <AlertCircle className="h-3.5 w-3.5" />
            Uncertainty & Coverage Notes
          </p>
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-xs text-amber-200/90">
            {uncertaintyNotes.map((note, idx) => (
              <li key={idx}>{note}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
