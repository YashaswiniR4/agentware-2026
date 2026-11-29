import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  Activity,
  ArrowLeft,
  Bot,
  Database,
  FileText,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { apiClient } from "../api/client";
import type { InvestigationResponse, SecurityEventResponse } from "../types/api";
import { ActionStatusPanel } from "../components/ActionStatusPanel";
import { EvidenceLedger } from "../components/EvidenceLedger";
import { IncidentReportView } from "../components/IncidentReportView";
import { InvestigationTimeline } from "../components/InvestigationTimeline";
import { ScoreBreakdownCard } from "../components/ScoreBreakdownCard";
import {
  EmptyPanel,
  ErrorBanner,
  LoadingPanel,
  TestNetNotice,
} from "../components/StateFeedback";
import {
  InvestigationStatusBadge,
  SeverityBadge,
  VerdictBadge,
} from "../components/StatusBadges";
import { ConfidenceMeter, SegmentedScoreBar } from "../components/ThreatScoreVisuals";

type DetailTab = "overview" | "timeline" | "evidence" | "report";

export function InvestigationDetailPage() {
  const { investigationId = "" } = useParams<{ investigationId: string }>();

  const [investigation, setInvestigation] = useState<InvestigationResponse | null>(null);
  const [eventDetail, setEventDetail] = useState<SecurityEventResponse | null>(null);
  const [activeTab, setActiveTab] = useState<DetailTab>("overview");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadDetail = useCallback(async () => {
    if (!investigationId) return;
    setLoading(true);
    setError(null);
    try {
      const inv = await apiClient.getInvestigation(investigationId);
      setInvestigation(inv);
      try {
        const ev = await apiClient.getEvent(inv.event_id);
        setEventDetail(ev);
      } catch {
        setEventDetail(null);
      }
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
    return <LoadingPanel label={`Loading investigation dossier ${investigationId}...`} />;
  }

  if (error !== null || !investigation) {
    return (
      <div className="space-y-4">
        <Link
          to="/investigations"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400 hover:text-cyan-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Investigations
        </Link>
        <ErrorBanner
          title="Unable to Load Investigation"
          error={error ?? "Investigation record not found."}
          onRetry={() => void loadDetail()}
        />
      </div>
    );
  }

  const tabs: { id: DetailTab; label: string; count?: number; icon: typeof ShieldCheck }[] = [
    {
      id: "overview",
      label: "Overview & Actions",
      count: investigation.actions.length,
      icon: ShieldCheck,
    },
    {
      id: "timeline",
      label: "Execution Timeline",
      count: investigation.steps.length,
      icon: Activity,
    },
    {
      id: "evidence",
      label: "Evidence Ledger",
      count: investigation.evidence_items.length,
      icon: Database,
    },
    {
      id: "report",
      label: "Incident Report",
      icon: FileText,
    },
  ];

  const pendingActionsCount = investigation.actions.filter(
    (a) => a.status === "pending_approval"
  ).length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/investigations"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition-colors hover:text-cyan-300"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Investigations
        </Link>

        <button
          type="button"
          onClick={() => void loadDetail()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Dossier
        </button>
      </div>

      {/* Incident Header Card */}
      <section className="soc-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800/80 pb-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="font-mono text-lg font-bold text-slate-50">
                {investigation.investigation_id}
              </h1>
              <InvestigationStatusBadge status={investigation.status} />
              <VerdictBadge verdict={investigation.verdict} />
              {pendingActionsCount > 0 && (
                <span className="rounded-full border border-amber-500/45 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-200">
                  {pendingActionsCount} action awaiting approval
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
              <span>
                Trigger Event:{" "}
                <code className="font-mono text-slate-200">{investigation.event_id}</code>
              </span>
              <span className="inline-flex items-center gap-1">
                <Bot className="h-3.5 w-3.5 text-violet-400" />
                Reasoner: <code className="font-mono text-violet-200">{investigation.reasoner_mode}</code>
              </span>
              <span>
                {investigation.tool_call_count} tool calls &middot; {investigation.iteration_count}{" "}
                iterations
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <div className="rounded-xl border border-slate-800 bg-[#080e1d]/90 px-3.5 py-2">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">
                Threat Score
              </div>
              <div className="mt-1">
                <SegmentedScoreBar score={investigation.threat_score} />
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#080e1d]/90 px-3.5 py-2">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">
                Confidence
              </div>
              <div className="mt-1">
                <ConfidenceMeter confidence={investigation.confidence} />
              </div>
            </div>
          </div>
        </div>

        {/* Triggering event context */}
        {eventDetail && (
          <div className="mt-4 rounded-xl border border-slate-800/80 bg-[#080e1d]/80 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2.5">
                <SeverityBadge severity={eventDetail.severity} />
                <span className="font-mono text-xs font-semibold text-slate-100">
                  {eventDetail.event_type}
                </span>
                <span className="text-xs text-slate-400">
                  User <code className="font-mono text-slate-200">{eventDetail.username}</code> from{" "}
                  <code className="font-mono text-cyan-300">{eventDetail.source_ip}</code>
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500">
                {new Date(eventDetail.timestamp).toLocaleString()}
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {eventDetail.description}
            </p>
          </div>
        )}

        {investigation.status === "failed" && investigation.error_message && (
          <div className="mt-4">
            <ErrorBanner
              title="Investigation Execution Failed"
              error={investigation.error_message}
            />
          </div>
        )}
      </section>

      <TestNetNotice />

      {/* Sub-view Tab Navigation */}
      <div
        role="tablist"
        aria-label="Investigation sections"
        className="flex flex-wrap items-center gap-2 rounded-2xl border border-slate-800/80 bg-[#090e1c]/90 p-2"
      >
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition-all ${
                active
                  ? "border border-cyan-500/40 bg-cyan-500/15 text-cyan-100 shadow-sm shadow-cyan-950/30"
                  : "border border-transparent text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              <Icon className={`h-3.5 w-3.5 ${active ? "text-cyan-300" : "text-slate-500"}`} />
              {tab.label}
              {tab.count !== undefined && (
                <span
                  className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                    active ? "bg-cyan-500/25 text-cyan-100" : "bg-slate-800 text-slate-400"
                  }`}
                >
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Tab panels */}
      {activeTab === "overview" && (
        <div className="space-y-5">
          {investigation.report ? (
            <ScoreBreakdownCard
              scoreBreakdown={investigation.report.observed_facts.score_breakdown}
              uncertaintyNotes={investigation.report.uncertainty_notes}
              confidence={investigation.confidence}
            />
          ) : (
            <EmptyPanel
              title="Deterministic Score Not Yet Finalized"
              description="Rule-based score breakdown appears once report synthesis runs, or see timeline steps for intermediate observations."
            />
          )}

          <ActionStatusPanel
            actions={investigation.actions}
            investigationId={investigation.investigation_id}
            onActionUpdated={loadDetail}
          />
        </div>
      )}

      {activeTab === "timeline" && <InvestigationTimeline steps={investigation.steps} />}

      {activeTab === "evidence" && <EvidenceLedger evidenceItems={investigation.evidence_items} />}

      {activeTab === "report" &&
        (investigation.report ? (
          <IncidentReportView
            report={investigation.report}
            investigationStatus={investigation.status}
            investigationConfidence={investigation.confidence}
            investigationErrorMessage={investigation.error_message}
          />
        ) : (
          <EmptyPanel
            title="Incident Report Not Available Yet"
            description="Complete any pending approvals or wait for investigation execution to finalize the structured Markdown report."
          />
        ))}
    </div>
  );
}
