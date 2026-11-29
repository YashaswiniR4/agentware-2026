import { useState } from "react";
import {
  AlertOctagon,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Eye,
  FileText,
  Shield,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type { InvestigationStepResponse, StepType } from "../types/api";
import { EmptyPanel } from "./StateFeedback";

const STEP_STYLE: Record<
  StepType,
  { label: string; badgeClass: string; nodeClass: string; icon: typeof Bot }
> = {
  decision_summary: {
    label: "AI Reasoning Step",
    badgeClass: "border-violet-500/35 bg-violet-500/12 text-violet-300",
    nodeClass: "border-violet-500/50 bg-violet-500/20 text-violet-300",
    icon: Bot,
  },
  tool_call: {
    label: "Tool Invocation",
    badgeClass: "border-cyan-500/35 bg-cyan-500/12 text-cyan-300",
    nodeClass: "border-cyan-500/50 bg-cyan-500/20 text-cyan-300",
    icon: Wrench,
  },
  tool_observation: {
    label: "Tool Observation",
    badgeClass: "border-sky-500/35 bg-sky-500/12 text-sky-300",
    nodeClass: "border-sky-500/50 bg-sky-500/20 text-sky-300",
    icon: Eye,
  },
  policy_decision: {
    label: "Policy Gate",
    badgeClass: "border-amber-500/35 bg-amber-500/12 text-amber-300",
    nodeClass: "border-amber-500/50 bg-amber-500/20 text-amber-300",
    icon: Shield,
  },
  approval_requested: {
    label: "Approval Requested",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-200",
    nodeClass: "border-amber-500/50 bg-amber-500/20 text-amber-200",
    icon: ShieldAlert,
  },
  approval_decision: {
    label: "Operator Decision",
    badgeClass: "border-cyan-500/40 bg-cyan-500/15 text-cyan-200",
    nodeClass: "border-cyan-500/50 bg-cyan-500/20 text-cyan-200",
    icon: CheckCircle2,
  },
  verification: {
    label: "Target Verification",
    badgeClass: "border-emerald-500/35 bg-emerald-500/12 text-emerald-300",
    nodeClass: "border-emerald-500/50 bg-emerald-500/20 text-emerald-300",
    icon: CheckCircle2,
  },
  report_generated: {
    label: "Report Generated",
    badgeClass: "border-emerald-500/35 bg-emerald-500/12 text-emerald-300",
    nodeClass: "border-emerald-500/50 bg-emerald-500/20 text-emerald-300",
    icon: FileText,
  },
  error: {
    label: "Execution Error",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    nodeClass: "border-rose-500/50 bg-rose-500/20 text-rose-300",
    icon: AlertOctagon,
  },
};

function PayloadDrawer({
  label,
  payload,
}: {
  label: string;
  payload: Record<string, unknown>;
}) {
  const [open, setOpen] = useState(false);

  return (
    <div className="rounded-lg border border-slate-800/90 bg-slate-950/80">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between px-3 py-1.5 text-left font-mono text-[11px] text-slate-300 transition-colors hover:bg-slate-900/90"
      >
        <span className="flex items-center gap-1.5">
          {open ? (
            <ChevronDown className="h-3.5 w-3.5 text-cyan-400" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
          )}
          {label}
        </span>
        <span className="text-[10px] text-slate-500">{open ? "Collapse" : "Inspect JSON"}</span>
      </button>
      {open && (
        <pre className="max-h-64 overflow-auto border-t border-slate-800/90 p-3 font-mono text-[11px] leading-relaxed text-cyan-100/90">
          {JSON.stringify(payload, null, 2)}
        </pre>
      )}
    </div>
  );
}

export function InvestigationTimeline({ steps }: { steps: InvestigationStepResponse[] }) {
  if (steps.length === 0) {
    return (
      <EmptyPanel
        title="No Execution Steps Recorded"
        description="This investigation does not yet have persisted timeline steps."
      />
    );
  }

  return (
    <section className="soc-panel rounded-2xl p-5">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div>
          <h3 className="text-base font-semibold text-slate-100">
            Investigation Execution Timeline ({steps.length} steps)
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Chronological trace of bounded decision summaries, tool calls, policy gates, and
            read-back verification. Private model reasoning tokens remain excluded.
          </p>
        </div>
      </div>

      <ol className="relative space-y-4 before:absolute before:left-4 before:top-3 before:bottom-3 before:w-px before:bg-gradient-to-b before:from-cyan-500/40 before:via-slate-700/60 before:to-transparent">
        {steps.map((step) => {
          const meta = STEP_STYLE[step.step_type] ?? {
            label: step.step_type,
            badgeClass: "border-slate-700 bg-slate-800 text-slate-300",
            nodeClass: "border-slate-700 bg-slate-800 text-slate-300",
            icon: Bot,
          };
          const Icon = meta.icon;

          return (
            <li key={`${step.step_number}-${step.created_at}`} className="relative pl-11">
              <div
                className={`absolute left-0 top-1 flex h-8 w-8 items-center justify-center rounded-xl border shadow-sm ${meta.nodeClass}`}
                aria-hidden="true"
              >
                <Icon className="h-4 w-4" />
              </div>

              <div className="rounded-xl border border-slate-800/90 bg-[#080e1d]/90 p-4 transition-colors hover:border-slate-700">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] font-semibold text-slate-500">
                      #{String(step.step_number).padStart(2, "0")}
                    </span>
                    <span
                      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold ${meta.badgeClass}`}
                    >
                      {meta.label}
                    </span>
                    {step.tool_name && (
                      <span className="rounded-md border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                        {step.tool_name}
                      </span>
                    )}
                    {step.policy_decision && (
                      <span className="rounded-md border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] text-amber-200">
                        policy: {step.policy_decision}
                      </span>
                    )}
                    {step.approval_decision && (
                      <span className="rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200">
                        approval: {step.approval_decision}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500">
                    <span className="inline-flex items-center gap-1">
                      <Clock className="h-3 w-3" />
                      {step.duration_ms} ms
                    </span>
                    <span>{new Date(step.created_at).toLocaleTimeString()}</span>
                  </div>
                </div>

                <p className="mt-2.5 text-xs leading-relaxed text-slate-200">
                  {step.decision_summary}
                </p>

                {step.evidence_refs.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Evidence Refs:
                    </span>
                    {step.evidence_refs.map((refId) => (
                      <code
                        key={refId}
                        className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                      >
                        {refId}
                      </code>
                    ))}
                  </div>
                )}

                {(step.tool_input || step.tool_observation || step.verification_result) && (
                  <div className="mt-3 space-y-2">
                    {step.tool_input && (
                      <PayloadDrawer label="Tool Input Arguments" payload={step.tool_input} />
                    )}
                    {step.tool_observation && (
                      <PayloadDrawer
                        label="Observed Tool Output"
                        payload={step.tool_observation}
                      />
                    )}
                    {step.verification_result && (
                      <PayloadDrawer
                        label="Read-Back Verification State"
                        payload={step.verification_result}
                      />
                    )}
                  </div>
                )}
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
