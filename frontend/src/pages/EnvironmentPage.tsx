import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  KeyRound,
  OctagonAlert,
  RefreshCw,
  RotateCcw,
  Server,
} from "lucide-react";
import { apiClient } from "../api/client";
import { ErrorBanner, LoadingPanel, TestNetNotice } from "../components/StateFeedback";
import { TestNetBadge } from "../components/StatusBadges";
import { useSoc } from "../context/SocContext";
import type { EnvironmentStateResponse } from "../types/api";

export function EnvironmentPage() {
  const { operatorKey, operatorName, openKeyModal, refreshGlobalStatus } = useSoc();

  const [envState, setEnvState] = useState<EnvironmentStateResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  // Emergency stop form
  const [stopReason, setStopReason] = useState("Operator safety control update");
  const [stopBusy, setStopBusy] = useState(false);

  // Reset form
  const [confirmReset, setConfirmReset] = useState(false);
  const [seedScenarioEvents, setSeedScenarioEvents] = useState(true);
  const [resetReason, setResetReason] = useState("Reset simulated environment for demo");
  const [resetBusy, setResetBusy] = useState(false);

  const loadState = useCallback(async () => {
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
    void loadState();
  }, [loadState]);

  const handleEmergencyStopSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    if (!envState) return;
    setStopBusy(true);
    setError(null);
    try {
      await apiClient.setEmergencyStop(
        {
          enabled: !envState.emergency_stop.enabled,
          updated_by: operatorName,
          reason: stopReason,
        },
        operatorKey,
      );
      await Promise.all([loadState(), refreshGlobalStatus()]);
    } catch (err) {
      setError(err);
    } finally {
      setStopBusy(false);
    }
  };

  const handleResetEnvironment = async (e: FormEvent) => {
    e.preventDefault();
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    setResetBusy(true);
    setError(null);
    try {
      const updated = await apiClient.resetEnvironment(
        {
          confirm_reset: confirmReset,
          requested_by: operatorName,
          reason: resetReason,
          seed_scenario_events: seedScenarioEvents,
        },
        operatorKey,
      );
      setEnvState(updated);
      setConfirmReset(false);
      await refreshGlobalStatus();
    } catch (err) {
      setError(err);
    } finally {
      setResetBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-slate-100">
            <Server className="h-5 w-5 text-cyan-400" />
            Simulated SOC Environment & Safety Controls
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            Live SQLite <code className="font-mono">sim_*</code> IAM, sessions, firewall
            rules, TEST-NET fixtures, emergency stop, and protected reset controls.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadState()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      <TestNetNotice />

      {error !== null && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {loading || !envState ? (
        <LoadingPanel message="Loading simulated environment state..." />
      ) : (
        <>
          {/* Safety Control Cards */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <form
              onSubmit={handleEmergencyStopSubmit}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
            >
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <OctagonAlert className="h-4 w-4 text-rose-400" />
                  Emergency Stop Kill Switch
                </h2>
                <span
                  className={`rounded px-2 py-0.5 font-mono text-xs font-semibold ${
                    envState.emergency_stop.enabled
                      ? "bg-rose-950 text-rose-300 border border-rose-700"
                      : "bg-emerald-950 text-emerald-300 border border-emerald-700"
                  }`}
                >
                  {envState.emergency_stop.enabled ? "ACTIVE" : "OFF"}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Current reason: {envState.emergency_stop.reason} (by{" "}
                <code className="font-mono text-slate-300">
                  {envState.emergency_stop.updated_by}
                </code>
                )
              </p>

              <div className="mt-3 flex flex-col gap-2.5 sm:flex-row">
                <input
                  type="text"
                  required
                  minLength={3}
                  value={stopReason}
                  onChange={(e) => setStopReason(e.target.value)}
                  className="flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={stopBusy}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50 ${
                    envState.emergency_stop.enabled
                      ? "bg-emerald-600 hover:bg-emerald-500"
                      : "bg-rose-600 hover:bg-rose-500"
                  }`}
                >
                  {stopBusy
                    ? "Updating..."
                    : envState.emergency_stop.enabled
                      ? "Lift Emergency Stop"
                      : "Enable Emergency Stop"}
                </button>
              </div>
            </form>

            <form
              onSubmit={handleResetEnvironment}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
            >
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <RotateCcw className="h-4 w-4 text-amber-400" />
                  Reset Simulated Environment
                </h2>
                {!operatorKey && (
                  <button
                    type="button"
                    onClick={openKeyModal}
                    className="inline-flex items-center gap-1 text-xs text-amber-300 hover:underline"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    Unlock Key
                  </button>
                )}
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Restores simulated IAM users, sessions, firewall rules, and telemetry logs
                ({envState.telemetry_log_count} logs).
              </p>

              <div className="mt-3 space-y-2.5">
                <input
                  type="text"
                  required
                  minLength={3}
                  value={resetReason}
                  onChange={(e) => setResetReason(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
                  <div className="flex flex-wrap gap-4">
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={confirmReset}
                        onChange={(e) => setConfirmReset(e.target.checked)}
                        className="rounded border-slate-700 bg-slate-950"
                      />
                      Confirm reset
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={seedScenarioEvents}
                        onChange={(e) => setSeedScenarioEvents(e.target.checked)}
                        className="rounded border-slate-700 bg-slate-950"
                      />
                      Seed 4 scenario events
                    </label>
                  </div>
                  <button
                    type="submit"
                    disabled={!confirmReset || resetBusy}
                    className="rounded-md border border-amber-600/80 bg-amber-950/60 px-3 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-900/70 disabled:opacity-40"
                  >
                    {resetBusy ? "Resetting..." : "Reset Simulated State"}
                  </button>
                </div>
              </div>
            </form>
          </div>

          {/* IAM Users & Sessions */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Simulated IAM Users ({envState.users.length})
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                      <th className="py-2 pr-3">Username</th>
                      <th className="py-2 pr-3">Role</th>
                      <th className="py-2 pr-3">MFA</th>
                      <th className="py-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {envState.users.map((u) => (
                      <tr key={u.username}>
                        <td className="py-2 pr-3 font-mono text-slate-200">
                          {u.username}{" "}
                          {u.is_protected === 1 && (
                            <span className="ml-1 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-300">
                              protected
                            </span>
                          )}
                        </td>
                        <td className="py-2 pr-3 text-slate-300">{u.role}</td>
                        <td className="py-2 pr-3 font-mono">
                          {u.mfa_enabled === 1 ? (
                            <span className="text-emerald-300">enabled</span>
                          ) : (
                            <span className="text-rose-300">disabled</span>
                          )}
                        </td>
                        <td className="py-2 font-mono">
                          {u.is_suspended === 1 ? (
                            <span className="text-rose-300">suspended</span>
                          ) : (
                            <span className="text-emerald-300">active</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Simulated Sessions ({envState.sessions.length})
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                      <th className="py-2 pr-3">Session ID</th>
                      <th className="py-2 pr-3">User</th>
                      <th className="py-2 pr-3">Source IP</th>
                      <th className="py-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {envState.sessions.map((s) => (
                      <tr key={s.session_id}>
                        <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                          {s.session_id}
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-200">{s.username}</td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                          {s.source_ip}
                        </td>
                        <td className="py-2 font-mono">
                          <span
                            className={
                              s.status === "active" ? "text-emerald-300" : "text-rose-300"
                            }
                          >
                            {s.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>

          {/* Firewall Rules & TEST-NET Threat Intel */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Simulated Firewall Rules ({envState.firewall_rules.length})
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                      <th className="py-2 pr-3">IP Address</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {envState.firewall_rules.map((fw) => (
                      <tr key={fw.rule_id}>
                        <td className="py-2 pr-3 font-mono text-slate-200">
                          {fw.ip_address}
                        </td>
                        <td className="py-2 pr-3 font-mono">
                          <span
                            className={
                              fw.action === "block" ? "text-rose-300" : "text-emerald-300"
                            }
                          >
                            {fw.action}
                          </span>
                        </td>
                        <td className="py-2 text-slate-300">{fw.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-100">
                  Simulated Threat Intel ({envState.threat_intel_ips.length})
                </h3>
                <TestNetBadge />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                      <th className="py-2 pr-3">IP Address</th>
                      <th className="py-2 pr-3">Reputation</th>
                      <th className="py-2">Category</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {envState.threat_intel_ips.map((ip) => (
                      <tr key={ip.ip_address}>
                        <td className="py-2 pr-3 font-mono text-slate-200">
                          {ip.ip_address}
                        </td>
                        <td className="py-2 pr-3 font-mono">
                          <span
                            className={
                              ip.reputation === "malicious"
                                ? "text-rose-300"
                                : "text-emerald-300"
                            }
                          >
                            {ip.reputation}
                          </span>
                        </td>
                        <td className="py-2 font-mono text-[11px] text-slate-300">
                          {ip.threat_category}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}
