import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Filter,
  RefreshCw,
  Search,
} from "lucide-react";
import { apiClient } from "../api/client";
import type {
  InvestigationResponse,
  InvestigationStatus,
  InvestigationVerdict,
} from "../types/api";
import { EmptyPanel, ErrorBanner, LoadingPanel } from "../components/StateFeedback";
import { InvestigationStatusBadge, VerdictBadge } from "../components/StatusBadges";
import { ConfidenceMeter, SegmentedScoreBar } from "../components/ThreatScoreVisuals";

const PAGE_SIZE = 20;

export function InvestigationsPage() {
  const [investigations, setInvestigations] = useState<InvestigationResponse[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState<InvestigationStatus | "">("");
  const [verdictFilter, setVerdictFilter] = useState<InvestigationVerdict | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadInvestigations = useCallback(async () => {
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
  }, [offset, statusFilter, verdictFilter]);

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  const visibleInvestigations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return investigations;
    return investigations.filter(
      (inv) =>
        inv.investigation_id.toLowerCase().includes(q) ||
        inv.event_id.toLowerCase().includes(q) ||
        inv.reasoner_mode.toLowerCase().includes(q) ||
        (inv.verdict ?? "").toLowerCase().includes(q)
    );
  }, [investigations, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-5">
      {/* Header & filter toolbar */}
      <section className="soc-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/35 bg-cyan-500/12 text-cyan-300">
              <Activity className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-slate-100">Investigations Workbench</h1>
              <p className="text-xs text-slate-400">
                {total} total persisted investigation run{total === 1 ? "" : "s"}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadInvestigations()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-cyan-400" : ""}`} />
            Refresh
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search case or event ID..."
                aria-label="Search investigations on current page"
                className="w-56 rounded-lg border border-slate-700/90 bg-slate-950/90 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-2">
              <Filter className="h-3.5 w-3.5 text-slate-500" />
              <select
                aria-label="Filter by investigation status"
                value={statusFilter}
                onChange={(e) => {
                  setOffset(0);
                  setStatusFilter(e.target.value as InvestigationStatus | "");
                }}
                className="rounded-lg border border-slate-700/90 bg-slate-950/90 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">All Statuses</option>
                <option value="awaiting_approval">Awaiting Approval</option>
                <option value="running">Running</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed</option>
              </select>

              <select
                aria-label="Filter by investigation verdict"
                value={verdictFilter}
                onChange={(e) => {
                  setOffset(0);
                  setVerdictFilter(e.target.value as InvestigationVerdict | "");
                }}
                className="rounded-lg border border-slate-700/90 bg-slate-950/90 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">All Verdicts</option>
                <option value="escalated_for_approval">Escalated for Approval</option>
                <option value="confirmed_threat_contained">Threat Contained</option>
                <option value="suspicious_monitor">Suspicious — Monitor</option>
                <option value="false_positive">False Positive</option>
                <option value="inconclusive">Inconclusive</option>
              </select>
            </div>
          </div>

          {(statusFilter || verdictFilter || searchQuery) && (
            <button
              type="button"
              onClick={() => {
                setOffset(0);
                setStatusFilter("");
                setVerdictFilter("");
                setSearchQuery("");
              }}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Reset filters
            </button>
          )}
        </div>
      </section>

      {error !== null && (
        <ErrorBanner
          title="Unable to Load Investigations"
          error={error}
          onRetry={() => void loadInvestigations()}
        />
      )}

      {loading ? (
        <LoadingPanel label="Loading investigation traces..." />
      ) : visibleInvestigations.length === 0 ? (
        <EmptyPanel
          title="No Investigations Found"
          description="No investigation records matched the active status or verdict filters."
          action={
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Return to SOC Overview
            </Link>
          }
        />
      ) : (
        <section className="soc-panel overflow-hidden rounded-2xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 bg-slate-900/60 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="px-3 py-3">Investigation</th>
                  <th className="px-3 py-3">Status</th>
                  <th className="px-3 py-3">Threat Score</th>
                  <th className="px-3 py-3">Verdict</th>
                  <th className="px-3 py-3">Confidence</th>
                  <th className="px-3 py-3">Tools</th>
                  <th className="px-3 py-3">Started</th>
                  <th className="px-3 py-3 text-right">Dossier</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {visibleInvestigations.map((inv) => (
                  <tr key={inv.investigation_id} className="transition-colors hover:bg-slate-900/60">
                    <td className="whitespace-nowrap px-3 py-3">
                      <Link
                        to={`/investigations/${inv.investigation_id}`}
                        className="whitespace-nowrap font-mono font-semibold text-cyan-300 hover:text-cyan-200 hover:underline"
                      >
                        {inv.investigation_id}
                      </Link>
                      <div className="mt-0.5 truncate max-w-[170px] font-mono text-[11px] text-slate-500" title={inv.event_id}>
                        {inv.event_id}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <InvestigationStatusBadge status={inv.status} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <SegmentedScoreBar score={inv.threat_score} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <VerdictBadge verdict={inv.verdict} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <ConfidenceMeter confidence={inv.confidence} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] text-slate-300">
                      <div>{inv.tool_call_count} tools &middot; {inv.iteration_count} iters</div>
                      <div className="truncate max-w-[130px] text-[10px] text-slate-500" title={inv.reasoner_mode}>
                        {inv.reasoner_mode}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] text-slate-400">
                      {new Date(inv.started_at).toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-right">
                      <Link
                        to={`/investigations/${inv.investigation_id}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200"
                      >
                        Inspect
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {total > PAGE_SIZE && (
            <div className="flex items-center justify-between border-t border-slate-800/80 bg-slate-900/40 px-4 py-3 text-xs text-slate-400">
              <span className="font-mono">
                Page {currentPage} of {totalPages} ({total} total)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={offset === 0}
                  onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  Prev
                </button>
                <button
                  type="button"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
