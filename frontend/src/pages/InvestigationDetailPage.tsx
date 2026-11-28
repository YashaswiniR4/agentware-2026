import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { AlertTriangle, ArrowLeft, RefreshCw } from "lucide-react";
import { apiClient } from "../api/client";
import { ActionStatusPanel } from "../components/ActionStatusPanel";
import { EvidenceLedger } from "../components/EvidenceLedger";
import { IncidentReportView } from "../components/IncidentReportView";
import { InvestigationTimeline } from "../components/InvestigationTimeline";
import { ScoreBreakdownCard } from "../components/ScoreBreakdownCard";
import { ErrorBanner, LoadingPanel, TestNetNotice } from "../components/StateFeedback";
import {
  InvestigationStatusBadge,
  SeverityBadge,
  VerdictBadge,
} from "../components/StatusBadges";
import type { InvestigationResponse, SecurityEventResponse } from "../types/api";

type TabId = "overview" | "timeline" | "evidence" | "report";

export function InvestigationDetailPage() {
  const { investigationId } = useParams<{ investigationId: string }>();
  const [investigation, setInvestigation] = useState<InvestigationResponse | null>(null);
  const [eventDetail, setEventDetail] = useState<SecurityEventResponse | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadDetail = useCallback(async () => {
    if (!investigationId) return;
    setLoading(true);
    setError(null);
    try {
      const inv = await apiClient.getInvestigation(investigationId);
      setInvestigation(inv);
      const ev =
        inv.report?.observed_facts.event ?? (await apiClient.getEvent(inv.event_id));
      setEventDetail(ev);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [investigationId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  if (loading) {
    return <LoadingPanel message="Loading investigation workbench..." />;
  }

  if (error !== null && !investigation) {
    return (
      <div className="space-y-4">
        <Link
          to="/investigations"
          className="inline-flex items-center gap-1.5 text-xs text-cyan-300 hover:underline"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Investigations
        </Link>
        <ErrorBanner error={error} />
      </div>
    );
  }

  if (!investigation) return null;

  const tabs: { id: TabId; label: string }[] = [
    { id: "overview", label: "Score & Actions" },
    { id: "timeline", label: `Execution Timeline (${investigation.steps.length})` },
    { id: "evidence", label: `Evidence Ledger (${investigation.evidence_items.length})` },
    { id: "report", label: "Incident Report" },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link
            to="/investigations"
            className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-cyan-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            All Investigations
          </Link>
          <div className="mt-1.5 flex flex-wrap items-center gap-2.5">
            <h1 className="font-mono text-lg font-bold text-slate-100">
              {investigation.investigation_id}
            </h1>
            <InvestigationStatusBadge status={investigation.status} />
            <VerdictBadge verdict={investigation.verdict} />
          </div>
          <p className="mt-1 font-mono text-xs text-slate-400">
            event={investigation.event_id} | reasoner={investigation.reasoner_mode} |
            iterations={investigation.iteration_count} | tool_calls=
            {investigation.tool_call_count}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadDetail()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {error !== null && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {investigation.status === "failed" && investigation.error_message && (
        <div className="flex items-start gap-2.5 rounded-lg border border-rose-700/70 bg-rose-950/60 p-4 text-xs text-rose-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold text-rose-100">Investigation Failed</p>
            <p className="mt-0.5">{investigation.error_message}</p>
          </div>
        </div>
      )}

      {eventDetail && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={eventDetail.severity} />
              <span className="text-sm font-semibold text-slate-100">
                {eventDetail.event_type}
              </span>
              <span className="font-mono text-xs text-cyan-300">
                {eventDetail.username} @ {eventDetail.source_ip}
              </span>
            </div>
            <span className="font-mono text-[11px] text-slate-400">
              {new Date(eventDetail.timestamp).toLocaleString()}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-300">{eventDetail.description}</p>
        </div>
      )}

      <TestNetNotice />

      {/* Workbench Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-800">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`border-b-2 px-4 py-2 text-xs font-semibold transition-colors ${
              activeTab === tab.id
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === "overview" && (
        <div className="space-y-5">
          <ScoreBreakdownCard
            scoreBreakdown={investigation.report?.observed_facts.score_breakdown ?? null}
            confidence={investigation.confidence}
            uncertaintyNotes={investigation.report?.uncertainty_notes ?? []}
          />
          <ActionStatusPanel
            investigationId={investigation.investigation_id}
            actions={investigation.actions}
            onUpdated={(updated) => setInvestigation(updated)}
          />
        </div>
      )}

      {activeTab === "timeline" && (
        <InvestigationTimeline steps={investigation.steps} />
      )}

      {activeTab === "evidence" && (
        <EvidenceLedger items={investigation.evidence_items} />
      )}

      {activeTab === "report" && (
        <IncidentReportView report={investigation.report} />
      )}
    </div>
  );
}
