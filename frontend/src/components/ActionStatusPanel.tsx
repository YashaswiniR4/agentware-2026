import { useState } from "react";
import { CheckCircle2, KeyRound, OctagonAlert, ShieldCheck, XCircle } from "lucide-react";
import { apiClient } from "../api/client";
import { useSoc } from "../context/SocContext";
import type { ActionRequestResponse, InvestigationResponse } from "../types/api";
import { ActionStatusBadge, PolicyDecisionBadge } from "./StatusBadges";
import { EmptyPanel, ErrorBanner } from "./StateFeedback";

export function ActionStatusPanel({
  investigationId,
  actions,
  onUpdated,
}: {
  investigationId: string;
  actions: ActionRequestResponse[];
  onUpdated: (updated: InvestigationResponse) => void;
}) {
  const { operatorKey, operatorName, openKeyModal, emergencyStop, refreshGlobalStatus } =
    useSoc();

  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const handleDecision = async (actionId: string, approve: boolean) => {
    if (!operatorKey) {
      openKeyModal();
      return;
    }
    const reason = (reasons[actionId] ?? "").trim();
    if (reason.length < 3) {
      setActionError(new Error("Please enter a decision reason (at least 3 characters)."));
      return;
    }

    setBusyActionId(actionId);
    setActionError(null);
    try {
      const updated = approve
        ? await apiClient.approveAction(
            investigationId,
            actionId,
            { reviewer: operatorName, decision_reason: reason },
            operatorKey,
          )
        : await apiClient.rejectAction(
            investigationId,
            actionId,
            { reviewer: operatorName, decision_reason: reason },
            operatorKey,
          );
      onUpdated(updated);
      await refreshGlobalStatus();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusyActionId(null);
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="mb-4">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <ShieldCheck className="h-4 w-4 text-cyan-400" />
          Simulated Containment Actions & Verification ({actions.length})
        </h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Every action passes backend policy evaluation before execution and target-specific
          verification read-back.
        </p>
      </div>

      {actionError !== null && (
        <div className="mb-4">
          <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
        </div>
      )}

      {actions.length === 0 ? (
        <EmptyPanel
          title="No containment actions requested"
          description="No simulated response actions were requested during this investigation."
        />
      ) : (
        <div className="space-y-3">
          {actions.map((action) => {
            const isPending = action.status === "pending_approval";
            const isBusy = busyActionId === action.action_id;
            return (
              <div
                key={action.action_id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-100">
                      {action.tool_name}
                    </span>
                    <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      target: {action.target_entity}
                    </span>
                    <PolicyDecisionBadge decision={action.policy_decision} />
                    <ActionStatusBadge status={action.status} />
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {action.action_id}
                  </span>
                </div>

                <p className="mt-2 text-xs text-slate-300">{action.policy_reason}</p>

                {action.reviewer && (
                  <p className="mt-1.5 text-xs text-slate-400">
                    Reviewer <code className="font-mono text-slate-200">{action.reviewer}</code>:{" "}
                    {action.decision_reason}
                  </p>
                )}

                {action.verification && (
                  <div className="mt-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                      Target Verification Read-Back
                    </p>
                    <pre className="mt-1 overflow-auto rounded border border-emerald-900/50 bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-200/90">
                      {JSON.stringify(action.verification, null, 2)}
                    </pre>
                  </div>
                )}

                {isPending && (
                  <div className="mt-4 rounded-lg border border-amber-700/60 bg-amber-950/20 p-3">
                    {emergencyStop?.enabled && (
                      <p className="mb-2 flex items-center gap-1.5 text-xs font-medium text-rose-300">
                        <OctagonAlert className="h-3.5 w-3.5 shrink-0" />
                        Emergency stop is active: approval attempts will return HTTP 409 and
                        preserve pending_approval until lifted.
                      </p>
                    )}

                    <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
                      <input
                        type="text"
                        placeholder="Operator decision reason (min 3 chars)..."
                        value={reasons[action.action_id] ?? ""}
                        onChange={(e) =>
                          setReasons((prev) => ({
                            ...prev,
                            [action.action_id]: e.target.value,
                          }))
                        }
                        className="flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                      />
                      <div className="flex items-center gap-2">
                        {!operatorKey && (
                          <button
                            type="button"
                            onClick={openKeyModal}
                            className="inline-flex items-center gap-1 rounded-md border border-amber-600/70 bg-amber-950/60 px-2.5 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-900/70"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            Unlock Key
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDecision(action.action_id, true)}
                          className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {isBusy ? "Processing..." : "Approve"}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDecision(action.action_id, false)}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-700 bg-rose-950/70 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-900 disabled:opacity-50"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          Reject
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
