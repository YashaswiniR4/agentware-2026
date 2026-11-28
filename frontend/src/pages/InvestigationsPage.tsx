import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, RefreshCw } from "lucide-react";
import { apiClient } from "../api/client";
import { EmptyPanel, ErrorBanner, LoadingPanel } from "../components/StateFeedback";
import { InvestigationStatusBadge, VerdictBadge } from "../components/StatusBadges";
import type {
  InvestigationResponse,
  InvestigationStatus,
  InvestigationVerdict,
} from "../types/api";

const PAGE_SIZE = 20;

export function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<InvestigationResponse[]>([]);
  const [total, setTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState<InvestigationStatus | "">("");
  const [verdictFilter, setVerdictFilter] = useState<InvestigationVerdict | "">("");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listInvestigations({
        status: statusFilter || undefined,
        verdict: verdictFilter || undefined,
        limit: PAGE_SIZE,
        offset,
      });
      setInvestigations(res.investigations);
      setTotal(res.total);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [statusFilter, verdictFilter, offset]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            Investigations Ledger
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            Browse all synchronous autonomous investigations, deterministic threat scores,
            verdicts, and incident reports.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadList()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <select
          value={statusFilter}
          onChange={(e) => {
            setOffset(0);
            setStatusFilter(e.target.value as InvestigationStatus | "");
          }}
          className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All statuses</option>
          <option value="running">running</option>
          <option value="awaiting_approval">awaiting_approval</option>
          <option value="completed">completed</option>
          <option value="failed">failed</option>
        </select>

        <select
          value={verdictFilter}
          onChange={(e) => {
            setOffset(0);
            setVerdictFilter(e.target.value as InvestigationVerdict | "");
          }}
          className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All verdicts</option>
          <option value="false_positive">false_positive</option>
          <option value="suspicious_monitor">suspicious_monitor</option>
          <option value="confirmed_threat_contained">confirmed_threat_contained</option>
          <option value="escalated_for_approval">escalated_for_approval</option>
          <option value="inconclusive">inconclusive</option>
        </select>

        <span className="ml-auto font-mono text-xs text-slate-400">
          Total: {total}
        </span>
      </div>

      {error !== null && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {loading ? (
        <LoadingPanel message="Loading investigations..." />
      ) : investigations.length === 0 ? (
        <EmptyPanel
          title="No matching investigations"
          description="Adjust your filters or start a new investigation from the SOC Overview page."
        />
      ) : (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-2 pr-3">Investigation</th>
                  <th className="py-2 pr-3">Event ID</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Confidence</th>
                  <th className="py-2 pr-3">Turns / Tools</th>
                  <th className="py-2 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {investigations.map((inv) => (
                  <tr key={inv.investigation_id} className="hover:bg-slate-950/40">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">
                      <Link
                        to={`/investigations/${inv.investigation_id}`}
                        className="hover:underline"
                      >
                        {inv.investigation_id}
                      </Link>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                      {inv.event_id}
                    </td>
                    <td className="py-2.5 pr-3">
                      <InvestigationStatusBadge status={inv.status} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <VerdictBadge verdict={inv.verdict} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-slate-100">
                      {inv.threat_score !== null ? `${inv.threat_score}/100` : "—"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">
                      {inv.confidence !== null ? `${Math.round(inv.confidence * 100)}%` : "—"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {inv.iteration_count} / {inv.tool_call_count}
                    </td>
                    <td className="py-2.5 text-right">
                      <Link
                        to={`/investigations/${inv.investigation_id}`}
                        className="inline-flex items-center gap-1 font-medium text-cyan-300 hover:text-cyan-200"
                      >
                        Workbench
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-3 text-xs text-slate-400">
            <span>
              Showing {offset + 1}–{Math.min(offset + PAGE_SIZE, total)} of {total}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
                className="rounded border border-slate-700 px-3 py-1 hover:bg-slate-800 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset((o) => o + PAGE_SIZE)}
                className="rounded border border-slate-700 px-3 py-1 hover:bg-slate-800 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
