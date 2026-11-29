import { useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  Activity,
  CheckCircle2,
  Database,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  OctagonAlert,
  RefreshCw,
  ServerCog,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { apiClient } from "../api/client";
import { useSoc } from "../context/SocContext";
import { OperatorKeyModal } from "./OperatorKeyModal";
import { ErrorBanner } from "./StateFeedback";

interface NavItem {
  to: string;
  label: string;
  subtitle: string;
  icon: typeof LayoutDashboard;
  badge?: number;
}

const ROUTE_TITLES: Record<string, { title: string; eyebrow: string }> = {
  "/": { title: "Security Operations Overview", eyebrow: "Real-Time Telemetry" },
  "/investigations": { title: "Investigations Workbench", eyebrow: "Case Triage & Trace" },
  "/approvals": { title: "Human Approval Queue", eyebrow: "Policy Gate Control" },
  "/environment": { title: "Simulated SOC Environment", eyebrow: "Containment & TEST-NET" },
};

export function AppLayout({ children }: { children: ReactNode }) {
  const {
    health,
    healthError,
    emergencyStop,
    pendingApprovalCount,
    operatorKey,
    operatorName,
    authError,
    clearOperatorSession,
    clearAuthError,
    openKeyModal,
    refreshGlobalStatus,
  } = useSoc();

  const location = useLocation();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [togglingStop, setTogglingStop] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [headerError, setHeaderError] = useState<unknown>(null);

  const isEmergencyStopped = emergencyStop?.enabled ?? false;
  const hasOperatorKey = Boolean(operatorKey);

  const routeMeta = location.pathname.startsWith("/investigations/")
    ? { title: "Investigation Deep-Dive", eyebrow: "Incident Dossier" }
    : ROUTE_TITLES[location.pathname] ?? { title: "SOC Console", eyebrow: "Operations" };

  const primaryNav: NavItem[] = [
    {
      to: "/",
      label: "SOC Overview",
      subtitle: "Events & threat posture",
      icon: LayoutDashboard,
    },
    {
      to: "/investigations",
      label: "Investigations",
      subtitle: "AI runs & score trace",
      icon: Activity,
    },
  ];

  const governanceNav: NavItem[] = [
    {
      to: "/approvals",
      label: "Approval Queue",
      subtitle: "Action sign-off gate",
      icon: ShieldCheck,
      badge: pendingApprovalCount > 0 ? pendingApprovalCount : undefined,
    },
    {
      to: "/environment",
      label: "SOC Environment",
      subtitle: "IAM, firewall & stop",
      icon: ServerCog,
    },
  ];

  async function handleEmergencyToggle() {
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    setTogglingStop(true);
    setHeaderError(null);
    try {
      await apiClient.setEmergencyStop(
        {
          enabled: !isEmergencyStopped,
          updated_by: operatorName || "soc_operator",
          reason: !isEmergencyStopped
            ? "Emergency stop enabled from SOC header switch"
            : "Emergency stop cleared from SOC header switch",
        },
        operatorKey
      );
      await refreshGlobalStatus();
    } catch (err) {
      setHeaderError(err);
    } finally {
      setTogglingStop(false);
    }
  }

  async function handleManualRefresh() {
    setRefreshing(true);
    setHeaderError(null);
    try {
      await refreshGlobalStatus();
    } finally {
      setRefreshing(false);
    }
  }

  function renderNavGroup(title: string, items: NavItem[]) {
    return (
      <div className="space-y-1.5">
        <div className="px-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
          {title}
        </div>
        <div className="space-y-1">
          {items.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setMobileNavOpen(false)}
                className={({ isActive }) =>
                  `group relative flex items-center justify-between rounded-xl px-3 py-2.5 transition-all ${
                    isActive
                      ? "border border-cyan-500/30 bg-gradient-to-r from-cyan-500/14 via-sky-500/8 to-transparent text-slate-50 shadow-sm shadow-cyan-950/30"
                      : "border border-transparent text-slate-400 hover:border-slate-800/80 hover:bg-slate-900/70 hover:text-slate-200"
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span
                        className="absolute left-0 top-2 bottom-2 w-0.5 rounded-r bg-cyan-400"
                        aria-hidden="true"
                      />
                    )}
                    <div className="flex min-w-0 items-center gap-3">
                      <div
                        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border transition-colors ${
                          isActive
                            ? "border-cyan-500/35 bg-cyan-500/15 text-cyan-300"
                            : "border-slate-800 bg-slate-900/90 text-slate-400 group-hover:border-slate-700 group-hover:text-slate-200"
                        }`}
                      >
                        <Icon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold tracking-wide">
                          {item.label}
                        </div>
                        <div className="truncate text-[10px] text-slate-500">{item.subtitle}</div>
                      </div>
                    </div>
                    {item.badge !== undefined && (
                      <span className="ml-2 inline-flex min-w-5 items-center justify-center rounded-full border border-amber-500/45 bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-amber-200">
                        {item.badge}
                      </span>
                    )}
                  </>
                )}
              </NavLink>
            );
          })}
        </div>
      </div>
    );
  }

  function renderSidebarContent() {
    return (
      <div className="flex h-full flex-col justify-between">
        <div>
          <div className="flex h-14 items-center gap-3 border-b border-slate-800/80 px-4">
            <div className="relative flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 via-sky-500/10 to-violet-500/20 text-cyan-300 shadow-inner shadow-cyan-500/20">
              <Shield className="h-4 w-4" />
              <span
                className={`absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full border border-[#090e1c] ${
                  healthError ? "bg-rose-400" : "bg-emerald-400"
                }`}
              />
            </div>
            <div className="min-w-0">
              <div className="truncate text-sm font-bold tracking-tight text-slate-100">
                Agentware
              </div>
              <div className="truncate font-mono text-[10px] uppercase tracking-wider text-cyan-400/90">
                Autonomous Investigator
              </div>
            </div>
          </div>

          <nav aria-label="Primary SOC navigation" className="space-y-6 p-3.5">
            {renderNavGroup("Operations", primaryNav)}
            {renderNavGroup("Governance & Control", governanceNav)}
          </nav>
        </div>

        <div className="space-y-3 border-t border-slate-800/80 p-3.5">
          <div className="rounded-xl border border-slate-800/90 bg-slate-900/60 p-3">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-medium text-slate-400">Execution Mode</span>
              <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider text-amber-300">
                TEST-NET SIM
              </span>
            </div>
            <div className="mt-2.5 space-y-1.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Backend API</span>
                <span className={healthError ? "font-medium text-rose-300" : "font-medium text-emerald-300"}>
                  {healthError ? "Offline" : health?.status ?? "Online"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-500">SQLite Store</span>
                <span className="font-mono text-slate-300">{health?.database ?? "checking"}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Kill Switch</span>
                <span
                  className={`font-semibold ${
                    isEmergencyStopped ? "text-rose-300" : "text-emerald-300"
                  }`}
                >
                  {isEmergencyStopped ? "ENGAGED" : "Armed Ready"}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="relative flex min-h-screen bg-[#060913] text-slate-100">
      {/* Subtle atmospheric dark-navy & violet top horizon */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-72 bg-[radial-gradient(ellipse_75%_55%_at_50%_-10%,rgba(56,189,248,0.10),rgba(139,92,246,0.05)_50%,transparent_80%)]"
      />

      {/* Desktop persistent sidebar */}
      <aside className="relative z-20 hidden w-64 shrink-0 border-r border-slate-800/80 bg-[#090e1c]/95 lg:flex lg:flex-col">
        {renderSidebarContent()}
      </aside>

      {/* Mobile slide-over navigation */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-10 flex w-68 flex-col border-r border-slate-800 bg-[#090e1c]">
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              className="absolute right-3 top-3.5 rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              aria-label="Close navigation menu"
            >
              <X className="h-4 w-4" />
            </button>
            {renderSidebarContent()}
          </aside>
        </div>
      )}

      {/* Workspace shell */}
      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex min-h-14 items-center justify-between gap-2 border-b border-slate-800/80 bg-[#070b17]/90 px-3 py-2 backdrop-blur-md sm:gap-3 sm:px-6">
          <div className="flex min-w-0 flex-1 items-center gap-2.5 sm:gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="shrink-0 rounded-lg border border-slate-800 bg-slate-900/90 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>

            <div className="min-w-0 flex-1">
              <div className="hidden text-[10px] font-semibold uppercase tracking-[0.14em] text-cyan-400/90 sm:block">
                {routeMeta.eyebrow}
              </div>
              <div className="truncate text-sm font-semibold text-slate-100">
                {routeMeta.title}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 flex-nowrap items-center gap-1.5 sm:gap-2">
            {/* API + DB status chip */}
            <div
              className={`hidden items-center gap-2 rounded-full border px-2.5 py-1 text-xs md:inline-flex ${
                healthError
                  ? "border-rose-500/40 bg-rose-500/12 text-rose-200"
                  : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              }`}
            >
              {healthError ? (
                <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              )}
              <span className="font-medium">
                {healthError ? "API Unreachable" : "API Online"}
              </span>
              {!healthError && health?.database && (
                <span className="inline-flex items-center gap-1 border-l border-emerald-500/25 pl-2 font-mono text-[10px] text-emerald-200/80">
                  <Database className="h-3 w-3" />
                  {health.database}
                </span>
              )}
            </div>

            {/* Emergency Stop Switch */}
            <button
              type="button"
              onClick={handleEmergencyToggle}
              disabled={togglingStop}
              title={
                hasOperatorKey
                  ? "Toggle global emergency stop kill switch"
                  : "Set operator key for this browser tab session to control emergency stop"
              }
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition-all focus:outline-none focus:ring-2 ${
                isEmergencyStopped
                  ? "border-rose-500/60 bg-rose-500/20 text-rose-100 shadow-sm shadow-rose-950/50 hover:bg-rose-500/30 focus:ring-rose-500/50"
                  : "border-slate-700/90 bg-slate-900/90 text-slate-200 hover:border-rose-500/45 hover:bg-rose-950/35 hover:text-rose-200 focus:ring-cyan-500/40"
              } disabled:opacity-50`}
            >
              <OctagonAlert
                className={`h-3.5 w-3.5 ${
                  isEmergencyStopped ? "animate-pulse text-rose-300" : "text-rose-400"
                }`}
              />
              <span className="hidden sm:inline">
                {isEmergencyStopped ? "Emergency Stop: ON" : "Emergency Stop"}
              </span>
              <span className="sm:hidden">{isEmergencyStopped ? "STOP ON" : "Stop"}</span>
            </button>

            {/* Operator Key Session Button + Explicit Logout */}
            <div className="inline-flex items-center gap-1">
              <button
                type="button"
                onClick={openKeyModal}
                title={
                  hasOperatorKey
                    ? "Manage operator session or rotate X-Operator-Key"
                    : "Configure X-Operator-Key for this tab session"
                }
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1.5 text-xs font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-cyan-500/40 sm:px-2.5 ${
                  hasOperatorKey
                    ? "border-cyan-500/40 bg-cyan-500/12 text-cyan-200 hover:bg-cyan-500/20"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20"
                }`}
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">
                  {hasOperatorKey ? operatorName : "Set Operator Key"}
                </span>
                <span className="sm:hidden">{hasOperatorKey ? "Auth" : "Key"}</span>
              </button>

              {hasOperatorKey && (
                <button
                  type="button"
                  onClick={() => {
                    clearOperatorSession();
                    setHeaderError(null);
                  }}
                  title="Log out operator session and clear sessionStorage key"
                  aria-label="Log out operator session"
                  className="rounded-lg border border-slate-700/90 bg-slate-900/90 p-1.5 text-slate-300 transition-colors hover:border-rose-500/45 hover:bg-rose-950/40 hover:text-rose-200 focus:outline-none focus:ring-2 focus:ring-rose-500/40"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {/* Quick telemetry refresh */}
            <button
              type="button"
              onClick={handleManualRefresh}
              disabled={refreshing}
              title="Refresh global API, approval queue, and emergency stop state"
              aria-label="Refresh global SOC status"
              className="rounded-lg border border-slate-800 bg-slate-900/90 p-1.5 text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500/40 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`} />
            </button>
          </div>
        </header>

        {/* System-wide critical banners */}
        <div className="space-y-2 px-4 pt-3 sm:px-6">
          {isEmergencyStopped && (
            <div
              role="status"
              className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/45 bg-gradient-to-r from-rose-950/80 via-rose-950/60 to-slate-900/90 px-4 py-2.5 text-xs text-rose-100 shadow-lg shadow-rose-950/20"
            >
              <div className="flex items-center gap-2.5">
                <OctagonAlert className="h-4 w-4 shrink-0 text-rose-400" />
                <span>
                  <strong className="font-semibold tracking-wide">
                    EMERGENCY STOP ACTIVE:
                  </strong>{" "}
                  All containment actions and approval executions are blocked ({emergencyStop?.reason || "No reason specified"}). Pending approvals remain preserved.
                </span>
              </div>
              <span className="font-mono text-[11px] text-rose-300">
                by {emergencyStop?.updated_by || "operator"}
              </span>
            </div>
          )}

          {healthError && (
            <div className="mx-auto max-w-7xl">
              <ErrorBanner
                title="FastAPI Backend Health Check Failed"
                error={healthError}
                onRetry={refreshGlobalStatus}
              />
            </div>
          )}

          {authError && (
            <div
              role="alert"
              className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/45 bg-gradient-to-r from-amber-950/75 via-amber-950/50 to-slate-900/90 px-4 py-2.5 text-xs text-amber-100 shadow-lg shadow-amber-950/20"
            >
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                <span>{authError}</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={openKeyModal}
                  className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/45 bg-amber-500/20 px-2.5 py-1 text-[11px] font-semibold text-amber-100 hover:bg-amber-500/30"
                >
                  <KeyRound className="h-3 w-3" />
                  Re-authenticate
                </button>
                <button
                  type="button"
                  onClick={clearAuthError}
                  aria-label="Dismiss authentication warning"
                  className="rounded p-1 text-amber-300/80 hover:bg-amber-500/15 hover:text-amber-100"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          {headerError !== null && (
            <div className="mx-auto max-w-7xl">
              <ErrorBanner
                title="Emergency Stop Update Failed"
                error={headerError}
                onRetry={() => setHeaderError(null)}
              />
            </div>
          )}
        </div>

        {/* Main dashboard content */}
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">{children}</main>
      </div>

      <OperatorKeyModal />
    </div>
  );
}
