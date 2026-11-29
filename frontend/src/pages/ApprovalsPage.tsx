import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, OctagonAlert, RefreshCw, ShieldCheck } from "lucide-react";
import { apiClient } from "../api/client";
import { useSoc } from "../context/SocContext";
import type { InvestigationResponse } from "../types/api";
import { ActionStatusPanel } from "../components/ActionStatusPanel";
import { EmptyPanel, ErrorBanner, LoadingPanel } from "../components/StateFeedback";
import { InvestigationStatusBadge, VerdictBadge } from "../components/StatusBadges";
import { SegmentedScoreBar } from "../components/ThreatScoreVisuals";

export function ApprovalsPage() {
  const { emergencyStop, refreshGlobalStatus } = useSoc();
  const [investigations, setInvestigations] = useState<InvestigationResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadApprovals = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listInvestigations({
        has_pending_approval: true,
        limit: 50,
      });
      setInvestigations(res.investigations);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadApprovals();
  }, [loadApprovals]);

  async function handleUpdated() {
    await Promise.all([loadApprovals(), refreshGlobalStatus()]);
  }

  return (
    <div className="space-y-5">
      <section className="soc-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-amber-500/35 bg-amber-500/12 text-amber-300">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-slate-100">Human Approval Queue</h1>
              <p className="text-xs text-slate-400">
                High-impact containment proposals gated behind policy sign-off (requires{" "}
                <code className="font-mono text-cyan-300">X-Operator-Key</code>).
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadApprovals()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-cyan-400" : ""}`} />
            Refresh Queue
          </button>
        </div>

        {emergencyStop?.enabled && (
          <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/45 bg-rose-500/12 p-3.5 text-xs text-rose-100">
            <OctagonAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>
              <strong>Emergency Stop Active:</strong> Approvals will return HTTP 409 Conflict
              without executing or discarding pending requests. Clear Emergency Stop in{" "}
              <Link to="/environment" className="font-semibold underline text-rose-200">
                SOC Environment
              </Link>{" "}
              when ready to resume executions.
            </span>
          </div>
        )}
      </section>

      {error !== null && (
        <ErrorBanner
          title="Unable to Load Approval Queue"
          error={error}
          onRetry={() => void loadApprovals()}
        />
      )}

      {loading ? (
        <LoadingPanel label="Loading pending containment approvals..." />
      ) : investigations.length === 0 ? (
        <EmptyPanel
          title="Approval Queue Clear"
          description="No investigations are currently paused at the policy approval gate."
          action={
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
            >
              Return to SOC Overview
            </Link>
          }
        />
      ) : (
        <div className="space-y-5">
          {investigations.map((inv) => (
            <div key={inv.investigation_id} className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-[#090e1c]/95 px-4 py-3">
                <div className="flex flex-wrap items-center gap-3">
                  <Link
                    to={`/investigations/${inv.investigation_id}`}
                    className="font-mono text-sm font-bold text-cyan-300 hover:underline"
                  >
                    {inv.investigation_id}
                  </Link>
                  <InvestigationStatusBadge status={inv.status} />
                  <VerdictBadge verdict={inv.verdict} />
                  <SegmentedScoreBar score={inv.threat_score} />
                </div>

                <Link
                  to={`/investigations/${inv.investigation_id}`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
                >
                  Inspect full evidence <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              <ActionStatusPanel
                actions={inv.actions}
                investigationId={inv.investigation_id}
                onActionUpdated={handleUpdated}
              />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
