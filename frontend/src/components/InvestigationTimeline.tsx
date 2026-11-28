import { useState } from "react";
import { ChevronDown, ChevronRight, Clock, GitCommitHorizontal } from "lucide-react";
import type { InvestigationStepResponse, StepType } from "../types/api";
import { EmptyPanel } from "./StateFeedback";

const STEP_COLOR: Record<StepType, string> = {
  decision_summary: "border-cyan-600/60 bg-cyan-950/50 text-cyan-300",
  tool_call: "border-sky-600/60 bg-sky-950/50 text-sky-300",
  tool_observation: "border-slate-600 bg-slate-800 text-slate-200",
  policy_decision: "border-amber-600/70 bg-amber-950/60 text-amber-300",
  approval_requested: "border-orange-600/70 bg-orange-950/60 text-orange-300",
  approval_decision: "border-emerald-600/70 bg-emerald-950/50 text-emerald-300",
  verification: "border-violet-600/70 bg-violet-950/60 text-violet-300",
  report_generated: "border-emerald-500/70 bg-emerald-950/60 text-emerald-200",
  error: "border-rose-600/70 bg-rose-950/70 text-rose-300",
};

function StepPayloadToggle({
  label,
  payload,
}: {
  label: string;
  payload: Record<string, unknown> | null;
}) {
  const [open, setOpen] = useState(false);
  if (!payload) return null;

  return (
    <div className="mt-2">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-300 hover:text-cyan-200"
      >
        {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
        {label}
      </button>
      {open && (
        <pre className="mt-1.5 max-h-60 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300">
          {JSON.stringify(payload, null, 2)}
        </pre>
      )}
    </div>
  );
}

export function InvestigationTimeline({ steps }: { steps: InvestigationStepResponse[] }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <GitCommitHorizontal className="h-4 w-4 text-cyan-400" />
            Investigation Execution Timeline ({steps.length} steps)
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Immutable audit trail of decision summaries, tool calls, observations, policy
            decisions, approvals, and verification (private chain-of-thought excluded).
          </p>
        </div>
      </div>

      {steps.length === 0 ? (
        <EmptyPanel
          title="No execution steps recorded"
          description="Steps will appear here as the investigation runs."
        />
      ) : (
        <ol className="space-y-3 border-l border-slate-800 pl-4">
          {steps.map((step) => (
            <li
              key={step.step_number}
              className="relative rounded-lg border border-slate-800 bg-slate-950/60 p-3.5"
            >
              <span className="absolute -left-[21px] top-4 h-2.5 w-2.5 rounded-full border border-slate-900 bg-cyan-400" />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-slate-500">
                    #{step.step_number}
                  </span>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] ${STEP_COLOR[step.step_type]}`}
                  >
                    {step.step_type}
                  </span>
                  {step.tool_name && (
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                      {step.tool_name}
                    </span>
                  )}
                  {step.policy_decision && (
                    <span className="rounded border border-amber-700/60 bg-amber-950/50 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                      policy: {step.policy_decision}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-3 font-mono text-[11px] text-slate-400">
                  {step.duration_ms > 0 && <span>{step.duration_ms} ms</span>}
                  <span className="inline-flex items-center gap-1">
                    <Clock className="h-3 w-3" />
                    {new Date(step.created_at).toLocaleTimeString()}
                  </span>
                </div>
              </div>

              <p className="mt-2 text-xs text-slate-200">{step.decision_summary}</p>

              {step.approval_decision && (
                <p className="mt-1 text-xs text-emerald-300">
                  Approval record: {step.approval_decision}
                </p>
              )}

              {step.evidence_refs.length > 0 && (
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-400">Evidence refs:</span>
                  {step.evidence_refs.map((ref) => (
                    <span
                      key={ref}
                      className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300"
                    >
                      {ref}
                    </span>
                  ))}
                </div>
              )}

              <StepPayloadToggle label="Tool Input" payload={step.tool_input} />
              <StepPayloadToggle label="Tool Observation" payload={step.tool_observation} />
              <StepPayloadToggle label="Verification Result" payload={step.verification_result} />
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
