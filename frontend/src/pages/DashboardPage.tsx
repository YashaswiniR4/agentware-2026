import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  OctagonAlert,
  Play,
  PlusCircle,
  Search,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { ApiClientError, apiClient } from "../api/client";
import { useSoc } from "../context/SocContext";
import type {
  InvestigationResponse,
  ScenarioDefinition,
  SecurityEventCreate,
  SecurityEventResponse,
  SeverityLevel,
} from "../types/api";
import {
  EmptyPanel,
  ErrorBanner,
  LoadingPanel,
  TestNetNotice,
} from "../components/StateFeedback";
import {
  InvestigationStatusBadge,
  SeverityBadge,
  TestNetBadge,
  VerdictBadge,
} from "../components/StatusBadges";
import {
  SegmentedScoreBar,
  SeverityDistributionBar,
  ThreatScoreGauge,
  type SeverityCounts,
} from "../components/ThreatScoreVisuals";

export function DashboardPage() {
  const navigate = useNavigate();
  const {
    health,
    healthError,
    emergencyStop,
    pendingApprovalCount,
    refreshGlobalStatus,
  } = useSoc();

  const [allEvents, setAllEvents] = useState<SecurityEventResponse[]>([]);
  const [totalEventsCount, setTotalEventsCount] = useState(0);
  const [investigations, setInvestigations] = useState<InvestigationResponse[]>([]);
  const [totalInvestigationsCount, setTotalInvestigationsCount] = useState(0);
  const [scenarios, setScenarios] = useState<ScenarioDefinition[]>([]);

  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | "all">("all");
  const [searchQuery, setSearchQuery] = useState("");

  const [loading, setLoading] = useState(true);
  const [actionBusyKey, setActionBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customEvent, setCustomEvent] = useState<SecurityEventCreate>({
    event_type: "suspicious_login",
    source_ip: "198.51.100.77",
    username: "jdoe",
    timestamp: new Date().toISOString(),
    description: "",
    severity: "high",
  });

  const loadDashboard = useCallback(
    async (clearExistingError = true) => {
      if (clearExistingError) {
        setError(null);
      }
      try {
        const [eventsRes, investigationsRes, scenariosRes] = await Promise.all([
          apiClient.listEvents({ limit: 100 }),
          apiClient.listInvestigations({ limit: 50 }),
          apiClient.listScenarios(),
        ]);
        setAllEvents(eventsRes.events);
        setTotalEventsCount(eventsRes.total);
        setInvestigations(investigationsRes.investigations);
        setTotalInvestigationsCount(investigationsRes.total);
        setScenarios(scenariosRes.scenarios);
      } catch (err) {
        setError(err);
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    void loadDashboard(true);
  }, [loadDashboard]);

  // Derived real metrics computed strictly from backend responses
  const severityCounts = useMemo<SeverityCounts>(() => {
    const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const ev of allEvents) {
      if (ev.severity in counts) {
        counts[ev.severity] += 1;
      }
    }
    return counts;
  }, [allEvents]);

  const investigationStats = useMemo(() => {
    let active = 0;
    let completed = 0;
    let awaiting = 0;
    let failed = 0;
    const scored: InvestigationResponse[] = [];

    for (const inv of investigations) {
      if (inv.status === "running") active += 1;
      else if (inv.status === "completed") completed += 1;
      else if (inv.status === "awaiting_approval") awaiting += 1;
      else if (inv.status === "failed") failed += 1;
      if (inv.threat_score !== null) {
        scored.push(inv);
      }
    }

    const peakInvestigation =
      scored.length > 0
        ? scored.reduce((best, cur) =>
            (cur.threat_score ?? 0) > (best.threat_score ?? 0) ? cur : best
          )
        : null;

    const avgScore =
      scored.length > 0
        ? Math.round(
            scored.reduce((sum, item) => sum + (item.threat_score ?? 0), 0) / scored.length
          )
        : null;

    return {
      active,
      completed,
      awaiting,
      failed,
      scoredCount: scored.length,
      peakInvestigation,
      avgScore,
    };
  }, [investigations]);

  const latestInvestigation = investigations[0] ?? null;

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return allEvents.filter((ev) => {
      if (severityFilter !== "all" && ev.severity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        ev.event_id.toLowerCase().includes(q) ||
        ev.event_type.toLowerCase().includes(q) ||
        ev.source_ip.toLowerCase().includes(q) ||
        ev.username.toLowerCase().includes(q) ||
        ev.description.toLowerCase().includes(q)
      );
    });
  }, [allEvents, severityFilter, searchQuery]);

  async function handleLaunchScenario(scenario: ScenarioDefinition) {
    setActionBusyKey(`scenario:${scenario.scenario_id}`);
    setError(null);
    try {
      let existingFound = false;
      try {
        await apiClient.getEvent(scenario.event.event_id);
        existingFound = true;
      } catch (lookupErr) {
        if (!(lookupErr instanceof ApiClientError && lookupErr.status === 404)) {
          throw lookupErr;
        }
      }

      if (!existingFound) {
        await apiClient.createEvent(scenario.event);
      }

      const investigation = await apiClient.startInvestigation(scenario.event.event_id);
      await refreshGlobalStatus();
      navigate(`/investigations/${investigation.investigation_id}`);
    } catch (err) {
      setError(err);
      await loadDashboard(false);
    } finally {
      setActionBusyKey(null);
    }
  }

  async function handleStartInvestigation(eventId: string) {
    setActionBusyKey(`event:${eventId}`);
    setError(null);
    try {
      const investigation = await apiClient.startInvestigation(eventId);
      await refreshGlobalStatus();
      navigate(`/investigations/${investigation.investigation_id}`);
    } catch (err) {
      setError(err);
      await loadDashboard(false);
    } finally {
      setActionBusyKey(null);
    }
  }

  async function handleCreateCustomEvent(e: FormEvent) {
    e.preventDefault();
    setActionBusyKey("custom:create");
    setError(null);
    try {
      const created = await apiClient.createEvent({
        ...customEvent,
        timestamp: new Date().toISOString(),
      });
      setCustomEvent((prev) => ({ ...prev, description: "" }));
      setShowCustomForm(false);

      const investigation = await apiClient.startInvestigation(created.event_id);
      await refreshGlobalStatus();
      navigate(`/investigations/${investigation.investigation_id}`);
    } catch (err) {
      setError(err);
      await loadDashboard(false);
    } finally {
      setActionBusyKey(null);
    }
  }

  if (loading) {
    return <LoadingPanel label="Loading live SOC telemetry, events, and investigations..." />;
  }

  const isEmergencyStopped = emergencyStop?.enabled ?? false;
  const criticalHighCount = severityCounts.critical + severityCounts.high;

  return (
    <div className="space-y-6">
      {error !== null && (
        <ErrorBanner
          title="SOC Operation Error"
          error={error}
          onRetry={() => void loadDashboard(true)}
        />
      )}

      {/* Executive KPI Strip (100% real backend totals) */}
      <section aria-label="Key SOC Metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="soc-panel rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Ingested Security Events
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
              <Terminal className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="font-mono text-3xl font-bold tracking-tight text-slate-50">
              {totalEventsCount}
            </span>
            <span className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 font-mono text-[11px] text-orange-300">
              {criticalHighCount} High/Crit
            </span>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            Stored in backend telemetry queue
          </p>
        </div>

        <div className="soc-panel rounded-2xl p-4">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Total Investigations
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-violet-500/30 bg-violet-500/10 text-violet-300">
              <Activity className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="font-mono text-3xl font-bold tracking-tight text-slate-50">
              {totalInvestigationsCount}
            </span>
            <div className="flex items-center gap-1.5 font-mono text-[11px]">
              <span className="text-emerald-300">{investigationStats.completed} done</span>
              <span className="text-slate-600">&middot;</span>
              <span className={investigationStats.failed > 0 ? "text-rose-300" : "text-slate-400"}>
                {investigationStats.failed} failed
              </span>
            </div>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            {investigationStats.active > 0
              ? `${investigationStats.active} investigation running now`
              : "Autonomous triage traces persisted"}
          </p>
        </div>

        <Link
          to="/approvals"
          className="soc-panel-interactive group rounded-2xl p-4 focus:outline-none focus:ring-2 focus:ring-cyan-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Pending Approvals
            </span>
            <span
              className={`flex h-8 w-8 items-center justify-center rounded-lg border ${
                pendingApprovalCount > 0
                  ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                  : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              }`}
            >
              <ShieldCheck className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span
              className={`font-mono text-3xl font-bold tracking-tight ${
                pendingApprovalCount > 0 ? "text-amber-300" : "text-slate-50"
              }`}
            >
              {pendingApprovalCount}
            </span>
            <span className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 group-hover:translate-x-0.5 transition-transform">
              Open Queue <ArrowRight className="h-3.5 w-3.5" />
            </span>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            {pendingApprovalCount > 0
              ? "Human sign-off required before execution"
              : "No containment actions awaiting review"}
          </p>
        </Link>

        <Link
          to="/environment"
          className="soc-panel-interactive group rounded-2xl p-4 focus:outline-none focus:ring-2 focus:ring-cyan-500/40"
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Safety &amp; Service Posture
            </span>
            <span
              className={`flex h-8 w-8 items-center justify-center rounded-lg border ${
                isEmergencyStopped || healthError
                  ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                  : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              }`}
            >
              {isEmergencyStopped ? (
                <OctagonAlert className="h-4 w-4" />
              ) : (
                <CheckCircle2 className="h-4 w-4" />
              )}
            </span>
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span
              className={`text-lg font-bold tracking-tight ${
                isEmergencyStopped
                  ? "text-rose-300"
                  : healthError
                  ? "text-rose-300"
                  : "text-emerald-300"
              }`}
            >
              {isEmergencyStopped
                ? "Kill Switch ENGAGED"
                : healthError
                ? "Backend Offline"
                : "Operational"}
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              {health?.database ?? "db"}
            </span>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            {isEmergencyStopped
              ? "All containment executions halted"
              : "Manage stop switch & simulated fixtures"}
          </p>
        </Link>
      </section>

      {/* Telemetry & Threat Score Overview */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left: Severity breakdown & Backend/AI Reasoner Status */}
        <div className="soc-panel flex flex-col justify-between rounded-2xl p-5 lg:col-span-7">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3.5">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Threat Severity Breakdown
                </h2>
                <p className="text-xs text-slate-400">
                  Real distribution across {allEvents.length} loaded event
                  {allEvents.length === 1 ? "" : "s"} — click a tier to filter queue below
                </p>
              </div>
              {severityFilter !== "all" && (
                <button
                  type="button"
                  onClick={() => setSeverityFilter("all")}
                  className="rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/20"
                >
                  Clear filter ({severityFilter})
                </button>
              )}
            </div>

            <div className="mt-4">
              <SeverityDistributionBar
                counts={severityCounts}
                activeFilter={severityFilter}
                onSelectSeverity={setSeverityFilter}
              />
            </div>
          </div>

          {/* Backend & AI Reasoner telemetry strip */}
          <div className="mt-5 grid grid-cols-1 gap-3 border-t border-slate-800/80 pt-4 sm:grid-cols-3">
            <div className="rounded-xl border border-slate-800/90 bg-[#080e1d]/80 p-3">
              <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <Database className="h-3 w-3 text-cyan-400" />
                Backend Health
              </div>
              <div className="mt-1.5 font-mono text-xs font-semibold text-slate-100">
                {healthError ? "Unreachable" : `${health?.service ?? "soc"} (${health?.status ?? "ok"})`}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#080e1d]/80 p-3">
              <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <Bot className="h-3 w-3 text-violet-400" />
                Last AI Run Mode
              </div>
              <div
                className="mt-1.5 truncate font-mono text-xs font-semibold text-slate-100"
                title={latestInvestigation ? latestInvestigation.reasoner_mode : undefined}
              >
                {latestInvestigation ? latestInvestigation.reasoner_mode : "No runs recorded"}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800/90 bg-[#080e1d]/80 p-3">
              <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                <AlertTriangle className="h-3 w-3 text-amber-400" />
                Reasoner Status
              </div>
              <div className="mt-1.5 truncate text-xs font-medium text-slate-200">
                {latestInvestigation?.status === "failed"
                  ? "Last run failed (inspect trace)"
                  : latestInvestigation
                  ? `Latest: ${latestInvestigation.status.replace("_", " ")}`
                  : "Ready on demand"}
              </div>
            </div>
          </div>
        </div>

        {/* Right: Real Threat Score Gauge Overview */}
        <div className="soc-panel flex flex-col justify-between rounded-2xl p-5 lg:col-span-5">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3.5">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Peak &amp; Mean Threat Score
              </h2>
              <p className="text-xs text-slate-400">
                Derived strictly from scored investigations
              </p>
            </div>
            <span className="font-mono text-[11px] text-slate-400">
              {investigationStats.scoredCount} scored
            </span>
          </div>

          <div className="my-4 flex flex-col items-center justify-center sm:flex-row sm:justify-around">
            <ThreatScoreGauge
              score={investigationStats.peakInvestigation?.threat_score ?? null}
              caption={
                investigationStats.peakInvestigation
                  ? "Peak Observed Score"
                  : "No Scored Cases Yet"
              }
              size="md"
            />

            <div className="mt-4 w-full space-y-2.5 sm:mt-0 sm:w-44">
              <div className="rounded-xl border border-slate-800/90 bg-[#080e1d]/80 p-3">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">
                  Mean Threat Score
                </div>
                <div className="mt-1 font-mono text-xl font-bold text-slate-100">
                  {investigationStats.avgScore !== null
                    ? `${investigationStats.avgScore} / 100`
                    : "—"}
                </div>
              </div>

              {investigationStats.peakInvestigation ? (
                <Link
                  to={`/investigations/${investigationStats.peakInvestigation.investigation_id}`}
                  className="block rounded-xl border border-cyan-500/30 bg-cyan-500/8 p-3 transition-colors hover:border-cyan-400/50 hover:bg-cyan-500/14"
                >
                  <div className="text-[10px] uppercase tracking-wider text-cyan-300">
                    Highest-Risk Case
                  </div>
                  <div className="mt-1 truncate font-mono text-xs font-semibold text-slate-100">
                    {investigationStats.peakInvestigation.investigation_id}
                  </div>
                  <div className="mt-1 text-[11px] text-cyan-400">Inspect dossier &rarr;</div>
                </Link>
              ) : (
                <div className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-3 text-[11px] text-slate-500">
                  Launch an investigation to compute deterministic threat scores.
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Recent Security Events & Recent Investigation Activity */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Recent Events */}
        <div className="soc-panel rounded-2xl p-5">
          <div className="mb-4 flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Recent Security Events</h2>
              <p className="text-xs text-slate-400">Latest telemetry arrivals</p>
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              Showing {Math.min(5, allEvents.length)} of {totalEventsCount}
            </span>
          </div>

          {allEvents.length === 0 ? (
            <EmptyPanel
              title="No Events Ingested"
              description="Launch a reproducible scenario below or ingest a custom security event."
            />
          ) : (
            <div className="space-y-2.5">
              {allEvents.slice(0, 5).map((ev) => {
                const isBusy = actionBusyKey === `event:${ev.event_id}`;
                return (
                  <div
                    key={ev.event_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800/90 bg-[#080e1d]/85 px-3.5 py-2.5 transition-colors hover:border-slate-700"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={ev.severity} />
                        <span className="truncate font-mono text-xs font-semibold text-slate-100">
                          {ev.event_type}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
                        <span>
                          User: <code className="font-mono text-slate-300">{ev.username}</code>
                        </span>
                        <span>
                          IP: <code className="font-mono text-cyan-300">{ev.source_ip}</code>
                        </span>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={actionBusyKey !== null}
                      onClick={() => void handleStartInvestigation(ev.event_id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/12 px-2.5 py-1.5 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-500/20 disabled:opacity-45"
                    >
                      <Play className="h-3 w-3" />
                      {isBusy ? "Running..." : "Investigate"}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Recent Investigation Activity */}
        <div className="soc-panel rounded-2xl p-5">
          <div className="mb-4 flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Recent Investigation Activity
              </h2>
              <p className="text-xs text-slate-400">Latest autonomous triage runs</p>
            </div>
            <Link
              to="/investigations"
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {investigations.length === 0 ? (
            <EmptyPanel
              title="No Investigations Started"
              description="Investigations appear here once you trigger triage on an ingested event or scenario."
            />
          ) : (
            <div className="space-y-2.5">
              {investigations.slice(0, 5).map((inv) => (
                <Link
                  key={inv.investigation_id}
                  to={`/investigations/${inv.investigation_id}`}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-[#080e1d]/85 px-3.5 py-2.5 transition-colors hover:border-cyan-500/35 hover:bg-slate-900/80"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="font-mono text-xs font-semibold text-cyan-300">
                        {inv.investigation_id}
                      </code>
                      <InvestigationStatusBadge status={inv.status} />
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2.5 text-[11px] text-slate-400">
                      <span>
                        Event: <code className="font-mono text-slate-300">{inv.event_id}</code>
                      </span>
                      <span>&middot;</span>
                      <span>{inv.tool_call_count} tool calls</span>
                      <VerdictBadge verdict={inv.verdict} />
                    </div>
                  </div>

                  <SegmentedScoreBar score={inv.threat_score} />
                </Link>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Reproducible TEST-NET Scenarios */}
      <section className="soc-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
          <div>
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-cyan-400" />
              <h2 className="text-base font-semibold text-slate-100">
                Reproducible Investigation Scenarios
              </h2>
              <TestNetBadge />
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Pre-configured sandbox scenarios using RFC 5737 TEST-NET fixtures for deterministic
              triage testing.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setShowCustomForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200"
          >
            <PlusCircle className="h-3.5 w-3.5 text-cyan-400" />
            Ingest Custom Event
            {showCustomForm ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
        </div>

        <TestNetNotice className="mt-4" />

        {/* Collapsible Custom Event Form */}
        {showCustomForm && (
          <form
            onSubmit={handleCreateCustomEvent}
            className="mt-4 space-y-4 rounded-xl border border-cyan-500/30 bg-[#080e1d]/95 p-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                Custom Security Event Submission
              </h3>
              <span className="text-[11px] text-slate-400">
                Creates event &amp; starts investigation immediately
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-300">
                  Event Type
                </label>
                <input
                  type="text"
                  required
                  value={customEvent.event_type}
                  onChange={(e) =>
                    setCustomEvent((prev) => ({ ...prev, event_type: e.target.value }))
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-300">
                  Source IP
                </label>
                <input
                  type="text"
                  required
                  value={customEvent.source_ip}
                  onChange={(e) =>
                    setCustomEvent((prev) => ({ ...prev, source_ip: e.target.value }))
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-300">
                  Username
                </label>
                <input
                  type="text"
                  required
                  value={customEvent.username}
                  onChange={(e) =>
                    setCustomEvent((prev) => ({ ...prev, username: e.target.value }))
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-300">
                  Severity
                </label>
                <select
                  value={customEvent.severity}
                  onChange={(e) =>
                    setCustomEvent((prev) => ({
                      ...prev,
                      severity: e.target.value as SeverityLevel,
                    }))
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                Event Description
              </label>
              <textarea
                rows={2}
                required
                value={customEvent.description}
                onChange={(e) =>
                  setCustomEvent((prev) => ({ ...prev, description: e.target.value }))
                }
                placeholder="Describe observed alert context, host details, or anomalous behavior..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCustomForm(false)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={actionBusyKey !== null}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {actionBusyKey === "custom:create" ? "Starting..." : "Create & Investigate"}
              </button>
            </div>
          </form>
        )}

        {scenarios.length === 0 ? (
          <div className="mt-4">
            <EmptyPanel
              title="No Scenarios Available"
              description="Backend /api/scenarios returned an empty scenario list."
            />
          </div>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-3.5 md:grid-cols-2">
            {scenarios.map((scenario) => {
              const isBusy = actionBusyKey === `scenario:${scenario.scenario_id}`;
              return (
                <article
                  key={scenario.scenario_id}
                  className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-[#080e1d]/90 p-4 transition-colors hover:border-cyan-500/35"
                >
                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <SeverityBadge severity={scenario.event.severity} />
                      <code className="font-mono text-[10px] text-slate-500">
                        {scenario.event.event_id}
                      </code>
                    </div>
                    <h3 className="mt-2.5 text-sm font-semibold text-slate-100">
                      {scenario.title}
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                      {scenario.event.description}
                    </p>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
                      <span>{scenario.event.username}</span>
                      <span className="text-slate-600">&middot;</span>
                      <span className="text-cyan-300">{scenario.event.source_ip}</span>
                    </div>

                    <button
                      type="button"
                      disabled={actionBusyKey !== null}
                      onClick={() => void handleLaunchScenario(scenario)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/40 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500 hover:text-slate-950 disabled:opacity-45"
                    >
                      <Play className="h-3.5 w-3.5" />
                      {isBusy ? "Running Triage..." : "Launch Scenario"}
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Complete Ingested Events Queue */}
      <section className="soc-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Security Events Queue ({filteredEvents.length})
            </h2>
            <p className="text-xs text-slate-400">
              Full ingested event backlog from SQLite event storage
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search type, user, IP..."
                aria-label="Search ingested events"
                className="w-48 rounded-lg border border-slate-700/90 bg-slate-950/90 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none sm:w-56"
              />
            </div>

            <select
              aria-label="Filter events by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as SeverityLevel | "all")}
              className="rounded-lg border border-slate-700/90 bg-slate-950/90 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="mt-4">
            <EmptyPanel
              title="No Matching Events"
              description="Adjust your severity filter or search query, or ingest a new event above."
            />
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 pr-4">Severity</th>
                  <th className="py-2.5 pr-4">Event ID</th>
                  <th className="py-2.5 pr-4">Event Type</th>
                  <th className="py-2.5 pr-4">Identity &amp; Source IP</th>
                  <th className="py-2.5 pr-4">Timestamp</th>
                  <th className="py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filteredEvents.map((ev) => {
                  const isBusy = actionBusyKey === `event:${ev.event_id}`;
                  return (
                    <tr key={ev.event_id} className="transition-colors hover:bg-slate-900/60">
                      <td className="whitespace-nowrap py-3 pr-4">
                        <SeverityBadge severity={ev.severity} />
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-[11px] text-slate-400">
                        {ev.event_id}
                      </td>
                      <td className="py-3 pr-4">
                        <div className="font-mono font-medium text-slate-100">{ev.event_type}</div>
                        <div className="mt-0.5 max-w-md truncate text-[11px] text-slate-400">
                          {ev.description}
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-[11px]">
                        <div className="text-slate-200">{ev.username}</div>
                        <div className="text-cyan-300">{ev.source_ip}</div>
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-[11px] text-slate-400">
                        {new Date(ev.timestamp).toLocaleString()}
                      </td>
                      <td className="whitespace-nowrap py-3 text-right">
                        <button
                          type="button"
                          disabled={actionBusyKey !== null}
                          onClick={() => void handleStartInvestigation(ev.event_id)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/12 px-2.5 py-1.5 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-500/25 disabled:opacity-45"
                        >
                          <Play className="h-3 w-3" />
                          {isBusy ? "Running..." : "Investigate"}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
