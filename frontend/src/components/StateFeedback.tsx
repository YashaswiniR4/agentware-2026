import { AlertTriangle, Inbox, KeyRound, Loader2 } from "lucide-react";
import { ApiClientError } from "../api/client";
import { useSoc } from "../context/SocContext";

export function LoadingPanel({ message = "Loading telemetry..." }: { message?: string }) {
  return (
    <div className="flex items-center justify-center gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-8 text-sm text-slate-300">
      <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyPanel({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center">
      <Inbox className="mb-2 h-8 w-8 text-slate-500" />
      <p className="text-sm font-medium text-slate-200">{title}</p>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
    </div>
  );
}

export function ErrorBanner({
  error,
  onDismiss,
}: {
  error: unknown;
  onDismiss?: () => void;
}) {
  const { openKeyModal } = useSoc();
  if (!error) return null;

  const isApiErr = error instanceof ApiClientError;
  const message = isApiErr
    ? error.detail
    : error instanceof Error
      ? error.message
      : String(error);
  const needsAuth = isApiErr && (error.status === 401 || error.status === 403);

  return (
    <div className="rounded-lg border border-rose-700/70 bg-rose-950/50 p-4 text-sm text-rose-200">
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <p className="font-medium text-rose-100">
              {isApiErr && error.status > 0 ? `HTTP ${error.status}` : "Request Error"}
            </p>
            <p className="mt-0.5 text-xs text-rose-200/90">{message}</p>
            {needsAuth && (
              <button
                type="button"
                onClick={openKeyModal}
                className="mt-2 inline-flex items-center gap-1.5 rounded border border-amber-500/60 bg-amber-950/60 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-900/60"
              >
                <KeyRound className="h-3.5 w-3.5" />
                Set Operator Key
              </button>
            )}
          </div>
        </div>
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            className="text-xs text-rose-300 hover:text-white"
          >
            Dismiss
          </button>
        )}
      </div>
    </div>
  );
}

export function TestNetNotice() {
  return (
    <div className="flex items-start gap-2.5 rounded-lg border border-amber-700/60 bg-amber-950/30 px-3.5 py-2.5 text-xs text-amber-200">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
      <p>
        <span className="font-semibold">Simulated Fixture Notice:</span> Addresses in{" "}
        <code className="font-mono text-amber-100">192.0.2.0/24</code>,{" "}
        <code className="font-mono text-amber-100">198.51.100.0/24</code>, and{" "}
        <code className="font-mono text-amber-100">203.0.113.0/24</code> are RFC 5737
        TEST-NET ranges backed strictly by local simulated threat-intel fixtures, not real
        public IP reputation.
      </p>
    </div>
  );
}
