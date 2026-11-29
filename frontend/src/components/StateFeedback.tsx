import type { ReactNode } from "react";
import { AlertTriangle, FlaskConical, KeyRound, Loader2, RefreshCw, ShieldAlert } from "lucide-react";
import { ApiClientError } from "../api/client";
import { useSoc } from "../context/SocContext";

export function LoadingPanel({ label = "Loading SOC telemetry..." }: { label?: string }) {
  return (
    <div
      className="soc-panel flex items-center justify-center gap-3 rounded-xl px-6 py-12 text-sm text-slate-300"
      role="status"
      aria-live="polite"
    >
      <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10">
        <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
      </div>
      <span>{label}</span>
    </div>
  );
}

export function EmptyPanel({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="soc-panel rounded-xl border-dashed border-slate-700/80 p-8 text-center">
      <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-slate-700/80 bg-slate-900/90 text-slate-400">
        <ShieldAlert className="h-5 w-5" />
      </div>
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-slate-400">
        {description}
      </p>
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  );
}

export function ErrorBanner({
  title = "Backend Request Failed",
  error,
  onRetry,
}: {
  title?: string;
  error: unknown;
  onRetry?: () => void;
}) {
  const { openKeyModal } = useSoc();
  const isApiErr = error instanceof ApiClientError;
  const status = isApiErr ? error.status : null;
  const message =
    error instanceof Error
      ? error.message
      : typeof error === "string"
      ? error
      : "Unexpected backend error occurred.";
  const isAuthError = status === 401 || status === 403;

  return (
    <div
      role="alert"
      className="rounded-xl border border-rose-500/40 bg-gradient-to-r from-rose-950/60 via-rose-950/40 to-slate-900/90 p-4 shadow-lg shadow-rose-950/20"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-rose-500/40 bg-rose-500/15 text-rose-300">
            <AlertTriangle className="h-4 w-4" />
          </div>
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-sm font-semibold text-rose-100">{title}</h4>
              {status !== null && (
                <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                  HTTP {status}
                </span>
              )}
            </div>
            <p className="text-xs leading-relaxed text-rose-200/90">{message}</p>
            {isAuthError && (
              <p className="text-[11px] text-amber-300">
                Operator credentials are required, rejected, or expired. Configure{" "}
                <code className="font-mono text-amber-200">X-Operator-Key</code> for this tab session
                to retry.
              </p>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2">
          {isAuthError && (
            <button
              type="button"
              onClick={openKeyModal}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/25 focus:outline-none focus:ring-2 focus:ring-amber-400/50"
            >
              <KeyRound className="h-3.5 w-3.5" />
              Set Operator Key
            </button>
          )}
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-100 transition-colors hover:bg-rose-500/25 focus:outline-none focus:ring-2 focus:ring-rose-400/50"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Retry
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

export function TestNetNotice({ className = "" }: { className?: string }) {
  return (
    <div
      className={`flex items-start gap-3 rounded-xl border border-amber-500/30 bg-gradient-to-r from-amber-500/10 via-amber-500/5 to-transparent px-4 py-3 text-xs text-amber-200/90 ${className}`}
    >
      <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-amber-500/35 bg-amber-500/15 text-amber-300">
        <FlaskConical className="h-3.5 w-3.5" />
      </div>
      <p className="leading-relaxed">
        <span className="font-semibold text-amber-200">
          Simulated SOC Environment &amp; RFC 5737 TEST-NET Fixtures:
        </span>{" "}
        Scenario events, IAM identities, host sessions, firewall rules, and IP reputation indicators
        (such as <code className="font-mono text-amber-100">198.51.100.0/24</code> and{" "}
        <code className="font-mono text-amber-100">203.0.113.0/24</code>) are local sandboxed SQLite
        fixtures. Containment actions mutate only this local simulation.
      </p>
    </div>
  );
}
