import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, CheckSquare, RefreshCw } from "lucide-react";
import { apiClient } from "../api/client";
import { ActionStatusPanel } from "../components/ActionStatusPanel";
import { EmptyPanel, ErrorBanner, LoadingPanel } from "../components/StateFeedback";
import { InvestigationStatusBadge, VerdictBadge } from "../components/StatusBadges";
import type { InvestigationResponse } from "../types/api";

export function ApprovalsPage() {
  const [queue, setQueue] = useState<InvestigationResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadApprovals = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listInvestigations({
        status: "awaiting_approval",
        limit: 100,
      });
      setQueue(res.investigations);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadApprovals();
  }, [loadApprovals]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-slate-100">
            <CheckSquare className="h-5 w-5 text-amber-400" />
            Human-in-the-Loop Approval Center
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            High-impact simulated actions (such as user suspension or admin containment)
            require explicit operator review with <code className="font-mono">X-Operator-Key</code>.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadApprovals()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {error !== null && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {loading ? (
        <LoadingPanel message="Loading pending approvals..." />
      ) : queue.length === 0 ? (
        <EmptyPanel
          title="Approval queue is clear"
          description="No investigations are currently awaiting operator approval."
        />
      ) : (
        <div className="space-y-5">
          {queue.map((inv) => (
            <div
              key={inv.investigation_id}
              className="rounded-xl border border-amber-700/50 bg-slate-900/60 p-5"
            >
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-semibold text-cyan-300">
                    {inv.investigation_id}
                  </span>
                  <InvestigationStatusBadge status={inv.status} />
                  <VerdictBadge verdict={inv.verdict} />
                  <span className="font-mono text-xs text-slate-300">
                    Score: {inv.threat_score ?? "—"}/100
                  </span>
                </div>
                <Link
                  to={`/investigations/${inv.investigation_id}`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:underline"
                >
                  Open Workbench
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              <ActionStatusPanel
                investigationId={inv.investigation_id}
                actions={inv.actions}
                onUpdated={() => {
                  void loadApprovals();
                }}
              />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
