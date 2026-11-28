import type {
  ActionStatus,
  EvidenceClassification,
  InvestigationStatus,
  InvestigationVerdict,
  PolicyDecision,
  SeverityLevel,
} from "../types/api";

const BASE =
  "inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium tracking-wide border";

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const styles: Record<SeverityLevel, string> = {
    low: "bg-slate-800/80 text-slate-300 border-slate-700",
    medium: "bg-amber-950/60 text-amber-300 border-amber-700/60",
    high: "bg-orange-950/70 text-orange-300 border-orange-700/60",
    critical: "bg-rose-950/80 text-rose-300 border-rose-700/70",
  };
  return <span className={`${BASE} uppercase ${styles[severity]}`}>{severity}</span>;
}

export function InvestigationStatusBadge({ status }: { status: InvestigationStatus }) {
  const styles: Record<InvestigationStatus, string> = {
    running: "bg-cyan-950/70 text-cyan-300 border-cyan-700/60",
    awaiting_approval: "bg-amber-950/70 text-amber-300 border-amber-600/70",
    completed: "bg-emerald-950/60 text-emerald-300 border-emerald-700/60",
    failed: "bg-rose-950/70 text-rose-300 border-rose-700/70",
  };
  return (
    <span className={`${BASE} ${styles[status]}`}>
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: InvestigationVerdict | null }) {
  if (!verdict) {
    return (
      <span className={`${BASE} bg-slate-900 text-slate-400 border-slate-700`}>
        pending
      </span>
    );
  }
  const styles: Record<InvestigationVerdict, string> = {
    false_positive: "bg-emerald-950/60 text-emerald-300 border-emerald-700/60",
    suspicious_monitor: "bg-amber-950/60 text-amber-300 border-amber-700/60",
    confirmed_threat_contained: "bg-cyan-950/70 text-cyan-300 border-cyan-700/60",
    escalated_for_approval: "bg-orange-950/70 text-orange-300 border-orange-700/60",
    inconclusive: "bg-slate-800 text-slate-300 border-slate-600",
  };
  return (
    <span className={`${BASE} ${styles[verdict]}`}>
      {verdict.replace(/_/g, " ")}
    </span>
  );
}

export function ClassificationBadge({
  classification,
}: {
  classification: EvidenceClassification;
}) {
  const styles: Record<EvidenceClassification, string> = {
    benign_context: "bg-emerald-950/50 text-emerald-300 border-emerald-800/60",
    suspicious_indicator: "bg-amber-950/60 text-amber-300 border-amber-700/60",
    malicious_indicator: "bg-rose-950/70 text-rose-300 border-rose-700/70",
    corroborating_telemetry: "bg-sky-950/60 text-sky-300 border-sky-700/60",
    containment_state: "bg-violet-950/60 text-violet-300 border-violet-700/60",
  };
  return (
    <span className={`${BASE} ${styles[classification]}`}>
      {classification.replace(/_/g, " ")}
    </span>
  );
}

export function PolicyDecisionBadge({ decision }: { decision: PolicyDecision }) {
  const styles: Record<PolicyDecision, string> = {
    permitted: "bg-emerald-950/60 text-emerald-300 border-emerald-700/60",
    requires_approval: "bg-amber-950/70 text-amber-300 border-amber-700/70",
    denied: "bg-rose-950/70 text-rose-300 border-rose-700/70",
  };
  return (
    <span className={`${BASE} ${styles[decision]}`}>
      policy: {decision.replace(/_/g, " ")}
    </span>
  );
}

export function ActionStatusBadge({ status }: { status: ActionStatus }) {
  const styles: Record<ActionStatus, string> = {
    pending_approval: "bg-amber-950/70 text-amber-300 border-amber-600/70",
    approved: "bg-sky-950/60 text-sky-300 border-sky-700/60",
    rejected: "bg-slate-800 text-slate-300 border-slate-600",
    executed: "bg-cyan-950/60 text-cyan-300 border-cyan-700/60",
    verified: "bg-emerald-950/70 text-emerald-300 border-emerald-600/70",
    denied: "bg-rose-950/70 text-rose-300 border-rose-700/70",
    failed: "bg-rose-950/80 text-rose-200 border-rose-600",
  };
  return (
    <span className={`${BASE} ${styles[status]}`}>
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function TestNetBadge() {
  return (
    <span className="inline-flex items-center rounded border border-amber-600/60 bg-amber-950/60 px-2 py-0.5 font-mono text-[11px] font-medium text-amber-300">
      RFC 5737 TEST-NET SIMULATED
    </span>
  );
}
