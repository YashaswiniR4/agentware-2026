import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Play,
  PlusCircle,
  RefreshCw,
  Rocket,
  ShieldAlert,
} from "lucide-react";
import { apiClient, ApiClientError } from "../api/client";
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
import { useSoc } from "../context/SocContext";
import type {
  InvestigationResponse,
  ScenarioDefinition,
  SecurityEventResponse,
  SeverityLevel,
} from "../types/api";

export function DashboardPage() {
  const navigate = useNavigate();
  const { pendingApprovalCount, emergencyStop, refreshGlobalStatus } = useSoc();

  const [events, setEvents] = useState<SecurityEventResponse[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationResponse[]>([]);
  const [scenarios, setScenarios] = useState<ScenarioDefinition[]>([]);
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | "">("");

  const [loading, setLoading] = useState(true);
  const [pageError, setPageError] = useState<unknown>(null);
  const [runningEventId, setRunningEventId] = useState<string | null>(null);

  // Custom event form state
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [eventType, setEventType] = useState("brute_force_login");
  const [sourceIp, setSourceIp] = useState("203.0.113.77");
  const [username, setUsername] = useState("bob");
  const [severity, setSeverity] = useState<SeverityLevel>("high");
  const [description, setDescription] = useState("");
  const [creatingEvent, setCreatingEvent] = useState(false);

  const loadDashboard = useCallback(async (clearError = true) => {
    setLoading(true);
    if (clearError) {
      setPageError(null);
    }
    try {
      const [evRes, invRes, scenRes] = await Promise.all([
        apiClient.listEvents({
          severity: severityFilter || undefined,
          limit: 100,
        }),
        apiClient.listInvestigations({ limit: 100 }),
        apiClient.listScenarios(),
      ]);
      setEvents(evRes.events);
      setInvestigations(invRes.investigations);
      setScenarios(scenRes.scenarios);
    } catch (err) {
      setPageError(err);
    } finally {
      setLoading(false);
    }
  }, [severityFilter]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const latestInvByEvent = new Map<string, InvestigationResponse>();
  for (const inv of investigations) {
    if (!latestInvByEvent.has(inv.event_id)) {
      latestInvByEvent.set(inv.event_id, inv);
    }
  }

  const handleRunInvestigation = async (eventId: string) => {
    if (runningEventId) return;
    setRunningEventId(eventId);
    setPageError(null);
    try {
      const inv = await apiClient.startInvestigation(eventId);
      await refreshGlobalStatus();
      navigate(`/investigations/${inv.investigation_id}`);
    } catch (err) {
      await loadDashboard(false);
      setPageError(err);
    } finally {
      setRunningEventId(null);
    }
  };

  const handleLaunchScenario = async (scenario: ScenarioDefinition) => {
    if (runningEventId) return;
    const evId = scenario.event.event_id;
    setRunningEventId(evId);
    setPageError(null);

    try {
      // Prevent duplicate event creation: check existing events before POST /api/events
      let exists = events.some((e) => e.event_id === evId);
      if (!exists) {
        try {
          await apiClient.getEvent(evId);
          exists = true;
        } catch (err) {
          if (err instanceof ApiClientError && err.status === 404) {
            exists = false;
          } else {
            throw err;
          }
        }
      }

      if (!exists) {
        try {
          await apiClient.createEvent(scenario.event);
        } catch (err) {
          // 409 means concurrent creation succeeded; reuse existing event safely
          if (!(err instanceof ApiClientError && err.status === 409)) {
            throw err;
          }
        }
      }

      const inv = await apiClient.startInvestigation(evId);
      await refreshGlobalStatus();
      navigate(`/investigations/${inv.investigation_id}`);
    } catch (err) {
      await loadDashboard(false);
      setPageError(err);
    } finally {
      setRunningEventId(null);
    }
  };

  const handleCreateCustomEvent = async (e: FormEvent) => {
    e.preventDefault();
    setCreatingEvent(true);
    setPageError(null);
    try {
      await apiClient.createEvent({
        event_type: eventType,
        source_ip: sourceIp,
        username,
        timestamp: new Date().toISOString(),
        description,
        severity,
      });
      setDescription("");
      setShowCreateForm(false);
      await loadDashboard();
    } catch (err) {
      setPageError(err);
    } finally {
      setCreatingEvent(false);
    }
  };

  const completedCount = investigations.filter((i) => i.status === "completed").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            SOC Operations Overview
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            Ingest suspicious security events, launch bounded AI investigations, and review
            simulated containment outcomes.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowCreateForm((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <PlusCircle className="h-3.5 w-3.5 text-cyan-400" />
            {showCreateForm ? "Close Event Form" : "Ingest Custom Event"}
          </button>
          <button
            type="button"
            onClick={() => void loadDashboard()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Ingested Events
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-slate-100">{events.length}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Investigations Completed
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-cyan-300">
            {completedCount}
            <span className="ml-1 text-xs font-normal text-slate-500">
              / {investigations.length}
            </span>
          </p>
        </div>
        <Link
          to="/approvals"
          className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 transition-colors hover:border-amber-700/70"
        >
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Pending Approvals
          </p>
          <p
            className={`mt-1 font-mono text-2xl font-bold ${
              pendingApprovalCount > 0 ? "text-amber-300" : "text-slate-200"
            }`}
          >
            {pendingApprovalCount}
          </p>
        </Link>
        <Link
          to="/environment"
          className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 transition-colors hover:border-slate-700"
        >
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Safety Kill Switch
          </p>
          <p
            className={`mt-1 font-mono text-lg font-bold ${
              emergencyStop?.enabled ? "text-rose-400" : "text-emerald-400"
            }`}
          >
            {emergencyStop?.enabled ? "STOP ACTIVE" : "NORMAL"}
          </p>
        </Link>
      </div>

      {pageError !== null && (
        <ErrorBanner error={pageError} onDismiss={() => setPageError(null)} />
      )}

      {/* Custom Event Ingestion Form */}
      {showCreateForm && (
        <form
          onSubmit={handleCreateCustomEvent}
          className="rounded-xl border border-cyan-800/50 bg-slate-900/80 p-5"
        >
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <ShieldAlert className="h-4 w-4 text-cyan-400" />
            Ingest Security Event (<code className="font-mono text-xs">POST /api/events</code>)
          </h2>
          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-4">
            <div>
              <label className="block text-xs text-slate-300">Event Type</label>
              <input
                type="text"
                required
                value={eventType}
                onChange={(e) => setEventType(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300">Source IP (IPv4 / IPv6)</label>
              <input
                type="text"
                required
                value={sourceIp}
                onChange={(e) => setSourceIp(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300">Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300">Severity</label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </div>
          </div>
          <div className="mt-3">
            <label className="block text-xs text-slate-300">Description</label>
            <textarea
              required
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the suspicious activity..."
              className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="mt-3 flex justify-end">
            <button
              type="submit"
              disabled={creatingEvent}
              className="rounded-md bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {creatingEvent ? "Ingesting..." : "Submit Security Event"}
            </button>
          </div>
        </form>
      )}

      {/* Reproducible Scenarios */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Rocket className="h-4 w-4 text-cyan-400" />
            Reproducible Demo Scenarios
          </h2>
          <TestNetBadge />
        </div>
        <TestNetNotice />

        {scenarios.length > 0 && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {scenarios.map((scen) => {
              const isBusy = runningEventId === scen.event.event_id;
              const existingInv = latestInvByEvent.get(scen.event.event_id);
              return (
                <div
                  key={scen.scenario_id}
                  className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-4"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-100">{scen.title}</h3>
                      <SeverityBadge severity={scen.event.severity} />
                    </div>
                    <p className="mt-1.5 text-xs text-slate-300">{scen.event.description}</p>
                    <p className="mt-2 font-mono text-[11px] text-slate-400">
                      user={scen.event.username} | ip={scen.event.source_ip} (TEST-NET)
                    </p>
                  </div>

                  <div className="mt-3 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                    {existingInv ? (
                      <Link
                        to={`/investigations/${existingInv.investigation_id}`}
                        className="text-xs font-medium text-cyan-300 hover:underline"
                      >
                        Latest: {existingInv.status} (score {existingInv.threat_score ?? "—"})
                      </Link>
                    ) : (
                      <span className="text-[11px] text-slate-500">Not investigated yet</span>
                    )}

                    <button
                      type="button"
                      disabled={runningEventId !== null}
                      onClick={() => void handleLaunchScenario(scen)}
                      className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                    >
                      <Play className="h-3.5 w-3.5" />
                      {isBusy ? "Investigating..." : "Ingest & Investigate"}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Event Queue */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-100">
            Ingested Security Events ({events.length})
          </h2>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as SeverityLevel | "")}
            className="rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All severities</option>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
        </div>

        {loading ? (
          <LoadingPanel message="Loading security events..." />
        ) : events.length === 0 ? (
          <EmptyPanel
            title="No security events ingested yet"
            description="Ingest a custom event above or launch one of the 4 reproducible scenarios."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-2 pr-3">Event ID</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">User / Source IP</th>
                  <th className="py-2 pr-3">Latest Investigation</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {events.map((ev) => {
                  const inv = latestInvByEvent.get(ev.event_id);
                  const isBusy = runningEventId === ev.event_id;
                  return (
                    <tr key={ev.event_id} className="hover:bg-slate-950/40">
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                        {ev.event_id}
                      </td>
                      <td className="py-2.5 pr-3">
                        <SeverityBadge severity={ev.severity} />
                      </td>
                      <td className="py-2.5 pr-3 text-slate-200">{ev.event_type}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                        {ev.username} @ {ev.source_ip}
                      </td>
                      <td className="py-2.5 pr-3">
                        {inv ? (
                          <Link
                            to={`/investigations/${inv.investigation_id}`}
                            className="inline-flex flex-wrap items-center gap-1.5 hover:underline"
                          >
                            <InvestigationStatusBadge status={inv.status} />
                            <VerdictBadge verdict={inv.verdict} />
                          </Link>
                        ) : (
                          <span className="text-slate-500">Uninvestigated</span>
                        )}
                      </td>
                      <td className="py-2.5 text-right">
                        <button
                          type="button"
                          disabled={runningEventId !== null}
                          onClick={() => void handleRunInvestigation(ev.event_id)}
                          className="inline-flex items-center gap-1 rounded border border-cyan-700/70 bg-cyan-950/50 px-2.5 py-1 text-[11px] font-medium text-cyan-200 hover:bg-cyan-900/60 disabled:opacity-50"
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
