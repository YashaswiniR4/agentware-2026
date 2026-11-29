import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  Flame,
  KeyRound,
  Lock,
  Network,
  OctagonAlert,
  RefreshCw,
  RotateCcw,
  Shield,
  Users,
} from "lucide-react";
import { apiClient } from "../api/client";
import { useSoc } from "../context/SocContext";
import type { EnvironmentStateResponse } from "../types/api";
import {
  ErrorBanner,
  LoadingPanel,
  TestNetNotice,
} from "../components/StateFeedback";
import { TestNetBadge } from "../components/StatusBadges";
import { ConfidenceMeter } from "../components/ThreatScoreVisuals";

export function EnvironmentPage() {
  const { operatorKey, operatorName, openKeyModal, refreshGlobalStatus } = useSoc();

  const [envState, setEnvState] = useState<EnvironmentStateResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const [stopReason, setStopReason] = useState("Operator emergency containment halt");
  const [togglingStop, setTogglingStop] = useState(false);

  const [confirmReset, setConfirmReset] = useState(false);
  const [seedScenarios, setSeedScenarios] = useState(true);
  const [resetReason, setResetReason] = useState("Reset sandboxed simulation environment");
  const [resetting, setResetting] = useState(false);

  const loadEnvironment = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const state = await apiClient.getEnvironmentState();
      setEnvState(state);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEnvironment();
  }, [loadEnvironment]);

  async function handleEmergencyStopSubmit(e: FormEvent) {
    e.preventDefault();
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    if (!envState) return;
    setTogglingStop(true);
    setError(null);
    try {
      await apiClient.setEmergencyStop(
        {
          enabled: !envState.emergency_stop.enabled,
          updated_by: operatorName || "soc_operator",
          reason: stopReason.trim() || "Emergency stop toggled by operator",
        },
        operatorKey
      );
      await Promise.all([loadEnvironment(), refreshGlobalStatus()]);
    } catch (err) {
      setError(err);
    } finally {
      setTogglingStop(false);
    }
  }

  async function handleResetSubmit(e: FormEvent) {
    e.preventDefault();
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    if (!confirmReset) return;
    setResetting(true);
    setError(null);
    try {
      await apiClient.resetEnvironment(
        {
          confirm_reset: true,
          requested_by: operatorName || "soc_operator",
          reason: resetReason.trim() || "Operator reset",
          seed_scenario_events: seedScenarios,
        },
        operatorKey
      );
      setConfirmReset(false);
      await Promise.all([loadEnvironment(), refreshGlobalStatus()]);
    } catch (err) {
      setError(err);
    } finally {
      setResetting(false);
    }
  }

  if (loading && !envState) {
    return <LoadingPanel label="Loading simulated SOC environment fixtures..." />;
  }

  const isStopped = envState?.emergency_stop.enabled ?? false;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold text-slate-100">Simulated SOC Environment</h1>
            <TestNetBadge label="LOCAL SQLITE SANDBOX" />
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Inspect simulated identities, sessions, firewall containment rules, and TEST-NET threat
            intel fixtures.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadEnvironment()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-cyan-400" : ""}`} />
          Refresh State
        </button>
      </div>

      <TestNetNotice />

      {error !== null && (
        <ErrorBanner
          title="Environment Operation Error"
          error={error}
          onRetry={() => void loadEnvironment()}
        />
      )}

      {envState && (
        <>
          {/* Summary counts bar */}
          <section className="grid grid-cols-2 gap-3.5 sm:grid-cols-5">
            <div className="soc-panel rounded-xl p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                IAM Identities
              </div>
              <div className="mt-1 font-mono text-2xl font-bold text-slate-100">
                {envState.users.length}
              </div>
            </div>
            <div className="soc-panel rounded-xl p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Active Sessions
              </div>
              <div className="mt-1 font-mono text-2xl font-bold text-cyan-300">
                {envState.sessions.filter((s) => s.status === "active").length}
                <span className="ml-1 text-xs font-normal text-slate-500">
                  / {envState.sessions.length}
                </span>
              </div>
            </div>
            <div className="soc-panel rounded-xl p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Firewall Rules
              </div>
              <div className="mt-1 font-mono text-2xl font-bold text-orange-300">
                {envState.firewall_rules.filter((r) => r.active === 1).length}
                <span className="ml-1 text-xs font-normal text-slate-500">active</span>
              </div>
            </div>
            <div className="soc-panel rounded-xl p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Threat Intel IPs
              </div>
              <div className="mt-1 font-mono text-2xl font-bold text-violet-300">
                {envState.threat_intel_ips.length}
              </div>
            </div>
            <div className="soc-panel col-span-2 rounded-xl p-3.5 sm:col-span-1">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Telemetry Logs
              </div>
              <div className="mt-1 font-mono text-2xl font-bold text-slate-100">
                {envState.telemetry_log_count}
              </div>
            </div>
          </section>

          {/* Operator Safety & Reset Controls */}
          <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Emergency Stop Control */}
            <form
              onSubmit={handleEmergencyStopSubmit}
              className={`soc-panel rounded-2xl p-5 ${
                isStopped ? "border-rose-500/45 bg-rose-950/15" : ""
              }`}
            >
              <div className="flex items-start justify-between gap-3 border-b border-slate-800/80 pb-3.5">
                <div className="flex items-center gap-2.5">
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-xl border ${
                      isStopped
                        ? "border-rose-500/45 bg-rose-500/20 text-rose-300"
                        : "border-slate-700 bg-slate-900 text-slate-300"
                    }`}
                  >
                    <OctagonAlert className="h-4 w-4" />
                  </div>
                  <div>
                    <h2 className="text-sm font-semibold text-slate-100">
                      Emergency Stop Kill Switch
                    </h2>
                    <p className="text-xs text-slate-400">
                      Blocks all automated &amp; operator-approved containment executions
                    </p>
                  </div>
                </div>

                <span
                  className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase ${
                    isStopped
                      ? "border-rose-500/50 bg-rose-500/20 text-rose-200"
                      : "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                  }`}
                >
                  {isStopped ? "ENGAGED" : "READY"}
                </span>
              </div>

              <div className="mt-4 space-y-3 text-xs">
                <div className="rounded-lg border border-slate-800/90 bg-[#080e1d]/85 p-3 text-slate-300">
                  <div>
                    Last Updated By:{" "}
                    <code className="font-mono text-cyan-300">
                      {envState.emergency_stop.updated_by}
                    </code>
                  </div>
                  <div className="mt-1 text-slate-400">
                    Reason: <span className="text-slate-200">{envState.emergency_stop.reason}</span>
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-300">
                    Audit Reason
                  </label>
                  <input
                    type="text"
                    required
                    value={stopReason}
                    onChange={(e) => setStopReason(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div className="flex items-center justify-between pt-1">
                  {!operatorKey ? (
                    <button
                      type="button"
                      onClick={openKeyModal}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-300 hover:text-amber-200"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      Set Operator Key Required
                    </button>
                  ) : (
                    <span className="font-mono text-[11px] text-slate-500">
                      Auth: {operatorName}
                    </span>
                  )}

                  <button
                    type="submit"
                    disabled={togglingStop}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors disabled:opacity-50 ${
                      isStopped
                        ? "bg-emerald-500 text-slate-950 hover:bg-emerald-400"
                        : "bg-rose-500 text-white hover:bg-rose-400"
                    }`}
                  >
                    <OctagonAlert className="h-3.5 w-3.5" />
                    {togglingStop
                      ? "Updating..."
                      : isStopped
                      ? "Clear Emergency Stop"
                      : "Activate Emergency Stop"}
                  </button>
                </div>
              </div>
            </form>

            {/* Environment Reset Control */}
            <form onSubmit={handleResetSubmit} className="soc-panel rounded-2xl p-5">
              <div className="flex items-start justify-between gap-3 border-b border-slate-800/80 pb-3.5">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-amber-500/35 bg-amber-500/12 text-amber-300">
                    <RotateCcw className="h-4 w-4" />
                  </div>
                  <div>
                    <h2 className="text-sm font-semibold text-slate-100">
                      Reset Sandboxed Simulation
                    </h2>
                    <p className="text-xs text-slate-400">
                      Restores simulated SQLite users, sessions, firewall rules &amp; events
                    </p>
                  </div>
                </div>
              </div>

              <div className="mt-4 space-y-3 text-xs">
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-300">
                    Reset Audit Reason
                  </label>
                  <input
                    type="text"
                    required
                    value={resetReason}
                    onChange={(e) => setResetReason(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <label className="flex items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={seedScenarios}
                    onChange={(e) => setSeedScenarios(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500/30"
                  />
                  Seed default TEST-NET scenario events after reset
                </label>

                <label className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/8 px-3 py-2 text-amber-200">
                  <input
                    type="checkbox"
                    checked={confirmReset}
                    onChange={(e) => setConfirmReset(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-amber-500 bg-slate-950 text-amber-500 focus:ring-amber-500/30"
                  />
                  Confirm full simulation database reset
                </label>

                <div className="flex justify-end pt-1">
                  <button
                    type="submit"
                    disabled={resetting || !confirmReset}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/45 bg-amber-500/15 px-3.5 py-2 text-xs font-semibold text-amber-200 transition-colors hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    {resetting ? "Resetting..." : "Reset Environment"}
                  </button>
                </div>
              </div>
            </form>
          </section>

          {/* 2x2 Simulated State Ledger Tables */}
          <section className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            {/* Simulated Users */}
            <div className="soc-panel rounded-2xl p-5">
              <div className="mb-3 flex items-center justify-between border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <Users className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-slate-100">Simulated IAM Users</h3>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {envState.users.length} accounts
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-[10px] uppercase tracking-wider text-slate-500">
                      <th className="py-2 pr-3">Username</th>
                      <th className="py-2 pr-3">Role &amp; Dept</th>
                      <th className="py-2 pr-3">MFA</th>
                      <th className="py-2 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {envState.users.map((u) => (
                      <tr key={u.username} className="hover:bg-slate-900/50">
                        <td className="py-2.5 pr-3 font-mono font-medium text-slate-100">
                          {u.username}
                          {u.is_protected === 1 && (
                            <span className="ml-1.5 inline-flex items-center gap-0.5 rounded border border-violet-500/35 bg-violet-500/12 px-1.5 py-0.5 text-[9px] uppercase text-violet-300">
                              <Lock className="h-2.5 w-2.5" />
                              Protected
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 text-slate-300">
                          {u.role} <span className="text-slate-500">/ {u.department}</span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px]">
                          <span className={u.mfa_enabled ? "text-emerald-300" : "text-amber-300"}>
                            {u.mfa_enabled ? "Enabled" : "Disabled"}
                          </span>
                        </td>
                        <td className="py-2.5 text-right">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              u.is_suspended === 1
                                ? "border-rose-500/35 bg-rose-500/12 text-rose-300"
                                : "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                            }`}
                          >
                            {u.is_suspended === 1 ? "Suspended" : "Active"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Simulated Sessions */}
            <div className="soc-panel rounded-2xl p-5">
              <div className="mb-3 flex items-center justify-between border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <Network className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-slate-100">Simulated Sessions</h3>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {envState.sessions.length} records
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-[10px] uppercase tracking-wider text-slate-500">
                      <th className="py-2 pr-3">Session ID</th>
                      <th className="py-2 pr-3">User</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {envState.sessions.map((s) => (
                      <tr key={s.session_id} className="hover:bg-slate-900/50">
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                          {s.session_id}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{s.username}</td>
                        <td className="py-2.5 pr-3 font-mono text-cyan-300">{s.source_ip}</td>
                        <td className="py-2.5 text-right">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              s.status === "revoked"
                                ? "border-slate-700 bg-slate-800 text-slate-400"
                                : "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                            }`}
                          >
                            {s.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Simulated Firewall Rules */}
            <div className="soc-panel rounded-2xl p-5">
              <div className="mb-3 flex items-center justify-between border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <Flame className="h-4 w-4 text-orange-400" />
                  <h3 className="text-sm font-semibold text-slate-100">Simulated Firewall Rules</h3>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {envState.firewall_rules.length} rules
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-[10px] uppercase tracking-wider text-slate-500">
                      <th className="py-2 pr-3">Rule</th>
                      <th className="py-2 pr-3">IP Address</th>
                      <th className="py-2 pr-3">Policy</th>
                      <th className="py-2 pr-3">State</th>
                      <th className="py-2">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {envState.firewall_rules.map((r) => (
                      <tr key={r.rule_id} className="hover:bg-slate-900/50">
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                          {r.rule_id}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-cyan-300">{r.ip_address}</td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                              r.action === "block"
                                ? "border-rose-500/35 bg-rose-500/12 text-rose-300"
                                : "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                            }`}
                          >
                            {r.action}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px]">
                          {r.active === 1 ? "active" : "inactive"}
                        </td>
                        <td className="py-2.5 text-slate-300">{r.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Simulated Threat Intel */}
            <div className="soc-panel rounded-2xl p-5">
              <div className="mb-3 flex items-center justify-between border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-violet-400" />
                  <h3 className="text-sm font-semibold text-slate-100">
                    TEST-NET Threat Intelligence
                  </h3>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {envState.threat_intel_ips.length} indicators
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-[10px] uppercase tracking-wider text-slate-500">
                      <th className="py-2 pr-3">IP Address</th>
                      <th className="py-2 pr-3">Reputation</th>
                      <th className="py-2 pr-3">Confidence</th>
                      <th className="py-2">Category</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {envState.threat_intel_ips.map((ti) => (
                      <tr key={ti.ip_address} className="hover:bg-slate-900/50">
                        <td className="py-2.5 pr-3 font-mono text-cyan-300">
                          <div>{ti.ip_address}</div>
                          {ti.is_test_net === 1 && (
                            <span className="text-[9px] uppercase text-amber-300/90">
                              RFC 5737 TEST-NET
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              ti.reputation === "malicious"
                                ? "border-rose-500/35 bg-rose-500/12 text-rose-300"
                                : ti.reputation === "suspicious"
                                ? "border-amber-500/35 bg-amber-500/12 text-amber-300"
                                : "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                            }`}
                          >
                            {ti.reputation}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3">
                          <ConfidenceMeter confidence={ti.confidence} />
                        </td>
                        <td className="py-2.5 text-slate-300">
                          <div>{ti.threat_category}</div>
                          <div className="text-[10px] text-slate-500">{ti.notes}</div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
