import { useState, type ReactNode } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  CheckSquare,
  KeyRound,
  Lock,
  Menu,
  OctagonAlert,
  SearchCode,
  Server,
  Shield,
  X,
} from "lucide-react";
import { apiClient, ApiClientError } from "../api/client";
import { useSoc } from "../context/SocContext";
import { OperatorKeyModal } from "./OperatorKeyModal";

export function AppLayout({ children }: { children: ReactNode }) {
  const {
    operatorKey,
    operatorName,
    openKeyModal,
    health,
    healthError,
    emergencyStop,
    pendingApprovalCount,
    refreshGlobalStatus,
  } = useSoc();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [toggleError, setToggleError] = useState<string | null>(null);
  const [togglingStop, setTogglingStop] = useState(false);

  const handleToggleEmergencyStop = async () => {
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    const nextState = !(emergencyStop?.enabled ?? false);
    setTogglingStop(true);
    setToggleError(null);
    try {
      await apiClient.setEmergencyStop(
        {
          enabled: nextState,
          updated_by: operatorName,
          reason: nextState
            ? "Emergency stop enabled from SOC Console header."
            : "Emergency stop lifted from SOC Console header.",
        },
        operatorKey,
      );
      await refreshGlobalStatus();
    } catch (err) {
      if (err instanceof ApiClientError) {
        setToggleError(err.detail);
        if (err.status === 401 || err.status === 403) {
          openKeyModal();
        }
      } else {
        setToggleError("Failed to toggle emergency stop.");
      }
    } finally {
      setTogglingStop(false);
    }
  };

  const navItems = [
    { to: "/", label: "SOC Overview", icon: Activity },
    { to: "/investigations", label: "Investigations", icon: SearchCode },
    {
      to: "/approvals",
      label: "Approval Center",
      icon: CheckSquare,
      badge: pendingApprovalCount,
    },
    { to: "/environment", label: "Simulated SOC", icon: Server },
  ];

  const navContent = (
    <nav className="flex flex-1 flex-col gap-1 px-3 py-4">
      {navItems.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === "/"}
            onClick={() => setMobileNavOpen(false)}
            className={({ isActive }) =>
              `flex items-center justify-between rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                isActive
                  ? "border border-cyan-700/60 bg-cyan-950/60 text-cyan-200"
                  : "border border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
              }`
            }
          >
            <span className="flex items-center gap-2.5">
              <Icon className="h-4 w-4" />
              {item.label}
            </span>
            {item.badge !== undefined && item.badge > 0 && (
              <span className="rounded-full bg-amber-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-amber-300">
                {item.badge}
              </span>
            )}
          </NavLink>
        );
      })}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col border-r border-slate-800 bg-slate-900/70 lg:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-800 px-4">
          <Shield className="h-5 w-5 text-cyan-400" />
          <div className="leading-tight">
            <p className="text-sm font-semibold tracking-tight text-slate-100">
              AI Cyber Investigator
            </p>
            <p className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Agentware SOC Console
            </p>
          </div>
        </div>
        {navContent}
        <div className="border-t border-slate-800 p-3 text-[11px] text-slate-400">
          <p className="font-medium text-slate-300">Simulated Containment Mode</p>
          <p className="mt-0.5">
            Actions modify local SQLite <code className="font-mono">sim_*</code> tables only.
          </p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/80"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 flex w-64 flex-col border-r border-slate-800 bg-slate-900">
            <div className="flex h-14 items-center justify-between border-b border-slate-800 px-4">
              <span className="flex items-center gap-2 text-sm font-semibold">
                <Shield className="h-5 w-5 text-cyan-400" />
                SOC Console
              </span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="rounded p-1 text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {navContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-slate-800 bg-slate-950/90 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="rounded p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>

            <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900 px-3 py-1 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  health?.status === "ok" ? "bg-emerald-400" : "bg-rose-500"
                }`}
              />
              <span className="text-slate-300">
                API:{" "}
                <span className="font-mono">
                  {health?.status === "ok" ? "connected" : "offline"}
                </span>
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              disabled={togglingStop}
              onClick={handleToggleEmergencyStop}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors ${
                emergencyStop?.enabled
                  ? "border-rose-500 bg-rose-950/90 text-rose-200 hover:bg-rose-900"
                  : "border-slate-700 bg-slate-900 text-slate-300 hover:border-rose-700 hover:text-rose-200"
              } disabled:opacity-50`}
            >
              <OctagonAlert className="h-3.5 w-3.5" />
              {emergencyStop?.enabled ? "Emergency Stop: ACTIVE" : "Emergency Stop: OFF"}
            </button>

            <button
              type="button"
              onClick={openKeyModal}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                operatorKey
                  ? "border-emerald-700/70 bg-emerald-950/50 text-emerald-300 hover:bg-emerald-950"
                  : "border-amber-700/70 bg-amber-950/40 text-amber-200 hover:bg-amber-950/70"
              }`}
            >
              {operatorKey ? (
                <>
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>Operator: {operatorName}</span>
                </>
              ) : (
                <>
                  <Lock className="h-3.5 w-3.5" />
                  <span>Unlock Operator Key</span>
                </>
              )}
            </button>
          </div>
        </header>

        {emergencyStop?.enabled && (
          <div className="border-b border-rose-700 bg-rose-950/90 px-4 py-2 text-xs text-rose-100 lg:px-6">
            <span className="font-semibold">EMERGENCY STOP ACTIVE:</span> All autonomous and
            approved simulated containment actions are blocked ({emergencyStop.reason} — set
            by <code className="font-mono">{emergencyStop.updated_by}</code>).
          </div>
        )}

        {healthError && (
          <div className="border-b border-rose-800 bg-rose-950/70 px-4 py-2 text-xs text-rose-200 lg:px-6">
            Backend connectivity warning: {healthError}
          </div>
        )}

        {toggleError && (
          <div className="flex items-center justify-between border-b border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200 lg:px-6">
            <span>Emergency stop update failed: {toggleError}</span>
            <button
              type="button"
              onClick={() => setToggleError(null)}
              className="underline hover:text-white"
            >
              Dismiss
            </button>
          </div>
        )}

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-6">{children}</main>
      </div>

      <OperatorKeyModal />
    </div>
  );
}
