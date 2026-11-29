import { useState } from "react";
import {
  CheckCircle2,
  KeyRound,
  OctagonAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { apiClient } from "../api/client";
import { useSoc } from "../context/SocContext";
import type { ActionRequestResponse } from "../types/api";
import { ActionStatusBadge, PolicyDecisionBadge } from "./StatusBadges";
import { EmptyPanel, ErrorBanner } from "./StateFeedback";

interface ActionStatusPanelProps {
  actions: ActionRequestResponse[];
  investigationId: string;
  onActionUpdated: () => Promise<void> | void;
}

export function ActionStatusPanel({
  actions,
  investigationId,
  onActionUpdated,
}: ActionStatusPanelProps) {
  const { operatorKey, operatorName, openKeyModal, emergencyStop, refreshGlobalStatus } =
    useSoc();

  const [reviewerByAction, setReviewerByAction] = useState<Record<string, string>>({});
  const [reasonByAction, setReasonByAction] = useState<Record<string, string>>({});
  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const isEmergencyStopped = emergencyStop?.enabled ?? false;

  async function handleDecision(actionId: string, decision: "approve" | "reject") {
    if (!operatorKey) {
      openKeyModal();
      return;
    }

    const reviewer = (reviewerByAction[actionId] ?? operatorName ?? "soc_operator").trim();
    const decisionReason = (
      reasonByAction[actionId] ??
      (decision === "approve"
        ? "Approved containment after reviewing observed evidence"
        : "Rejected automated containment after operator review")
    ).trim();

    if (!reviewer || !decisionReason) {
      setActionError("Reviewer identifier and decision reason are required.");
      return;
    }

    setBusyActionId(actionId);
    setActionError(null);
    try {
      if (decision === "approve") {
        await apiClient.approveAction(
          investigationId,
          actionId,
          { reviewer, decision_reason: decisionReason },
          operatorKey
        );
      } else {
        await apiClient.rejectAction(
          investigationId,
          actionId,
          { reviewer, decision_reason: decisionReason },
          operatorKey
        );
      }
      await Promise.all([refreshGlobalStatus(), Promise.resolve(onActionUpdated())]);
    } catch (err) {
      setActionError(err);
    } finally {
      setBusyActionId(null);
    }
  }

  if (actions.length === 0) {
    return (
      <EmptyPanel
        title="No Containment Actions Proposed"
        description="This investigation did not propose host, IAM, or firewall containment actions."
      />
    );
  }

  return (
    <section className="soc-panel rounded-2xl p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
            <ShieldCheck className="h-3 w-3" />
            Policy Gate &amp; Target Verification
          </span>
          <h3 className="mt-1.5 text-base font-semibold text-slate-100">
            Response Actions ({actions.length})
          </h3>
        </div>
      </div>

      {isEmergencyStopped && (
        <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-rose-500/45 bg-rose-500/10 p-3.5 text-xs text-rose-100">
          <OctagonAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>
            <strong>Emergency Stop Engaged:</strong> Approval execution returns HTTP 409 and keeps
            pending actions in <code className="font-mono text-rose-200">pending_approval</code>{" "}
            until emergency stop is disabled. Rejections remain permitted.
          </span>
        </div>
      )}

      {actionError !== null && (
        <div className="mb-4">
          <ErrorBanner
            title="Action Decision Rejected"
            error={actionError}
            onRetry={() => setActionError(null)}
          />
        </div>
      )}

      <div className="space-y-4">
        {actions.map((action) => {
          const isPending = action.status === "pending_approval";
          const isBusy = busyActionId === action.action_id;
          const reviewerValue = reviewerByAction[action.action_id] ?? operatorName;
          const reasonValue = reasonByAction[action.action_id] ?? "";

          return (
            <article
              key={action.action_id}
              className={`rounded-xl border p-4 transition-colors ${
                isPending
                  ? "border-amber-500/40 bg-gradient-to-br from-amber-500/8 via-slate-900/90 to-slate-950"
                  : "border-slate-800/90 bg-[#080e1d]/90"
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                      {action.tool_name}
                    </span>
                    <span className="text-xs text-slate-400">
                      Target:{" "}
                      <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-slate-100">
                        {action.target_entity}
                      </code>
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">
                    Policy Evaluation: <span className="text-slate-200">{action.policy_reason}</span>
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <PolicyDecisionBadge decision={action.policy_decision} />
                  <ActionStatusBadge status={action.status} />
                </div>
              </div>

              <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
                <div className="rounded-lg border border-slate-800/90 bg-slate-950/90 p-3">
                  <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Requested Arguments
                  </div>
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] text-slate-300">
                    {JSON.stringify(action.arguments, null, 2)}
                  </pre>
                </div>

                <div className="rounded-lg border border-slate-800/90 bg-slate-950/90 p-3">
                  <div className="mb-1.5 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    <span>Read-Back Target Verification</span>
                    {action.verification && (
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <CheckCircle2 className="h-3 w-3" />
                        Recorded
                      </span>
                    )}
                  </div>
                  {action.verification ? (
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] text-emerald-200/90">
                      {JSON.stringify(action.verification, null, 2)}
                    </pre>
                  ) : (
                    <p className="text-xs text-slate-500">
                      {isPending
                        ? "Awaiting operator sign-off before execution and target verification."
                        : "No read-back state recorded for this action status."}
                    </p>
                  )}
                </div>
              </div>

              {action.reviewer && (
                <div className="mt-3 flex flex-wrap items-center gap-3 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2 text-xs text-slate-300">
                  <span>
                    Reviewer: <code className="font-mono text-cyan-300">{action.reviewer}</code>
                  </span>
                  {action.decision_reason && (
                    <span className="text-slate-400">
                      Reason: <span className="text-slate-200">{action.decision_reason}</span>
                    </span>
                  )}
                  <span className="ml-auto font-mono text-[11px] text-slate-500">
                    Updated {new Date(action.updated_at).toLocaleString()}
                  </span>
                </div>
              )}

              {isPending && (
                <div className="mt-4 space-y-3 rounded-xl border border-amber-500/30 bg-slate-950/80 p-3.5">
                  {!operatorKey && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                      <span>
                        Operator key required (<code className="font-mono">X-Operator-Key</code>) to sign off on actions.
                      </span>
                      <button
                        type="button"
                        onClick={openKeyModal}
                        className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/45 bg-amber-500/20 px-2.5 py-1 text-[11px] font-semibold text-amber-100 hover:bg-amber-500/30"
                      >
                        <KeyRound className="h-3 w-3" />
                        Set Operator Key
                      </button>
                    </div>
                  )}

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label className="mb-1 block text-[11px] font-medium text-slate-400">
                        Reviewer ID
                      </label>
                      <input
                        type="text"
                        value={reviewerValue}
                        onChange={(e) =>
                          setReviewerByAction((prev) => ({
                            ...prev,
                            [action.action_id]: e.target.value,
                          }))
                        }
                        placeholder="soc_operator"
                        className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/25"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label className="mb-1 block text-[11px] font-medium text-slate-400">
                        Audit Decision Reason
                      </label>
                      <input
                        type="text"
                        value={reasonValue}
                        onChange={(e) =>
                          setReasonByAction((prev) => ({
                            ...prev,
                            [action.action_id]: e.target.value,
                          }))
                        }
                        placeholder="Document containment authorization or rejection rationale..."
                        className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/25"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => handleDecision(action.action_id, "reject")}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5 text-slate-400" />
                      Reject Action
                    </button>
                    <button
                      type="button"
                      disabled={isBusy || isEmergencyStopped}
                      onClick={() => handleDecision(action.action_id, "approve")}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 shadow-sm shadow-cyan-500/25 transition-colors hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      {isBusy ? "Executing..." : "Approve & Execute"}
                    </button>
                  </div>
                </div>
              )}
            </article>
          );
        })}
      </div>
    </section>
  );
}
