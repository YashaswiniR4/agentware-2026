import { Loader2 } from "lucide-react";
import type {
  ActionStatus,
  EvidenceClassification,
  InvestigationStatus,
  InvestigationVerdict,
  PolicyDecision,
  SeverityLevel,
} from "../types/api";

interface BadgeSpec {
  classes: string;
  dotClass: string;
  label?: string;
}

const SEVERITY_MAP: Record<SeverityLevel, BadgeSpec> = {
  critical: {
    classes: "border-rose-500/35 bg-rose-500/12 text-rose-300",
    dotClass: "bg-rose-400",
    label: "Critical",
  },
  high: {
    classes: "border-orange-500/35 bg-orange-500/12 text-orange-300",
    dotClass: "bg-orange-400",
    label: "High",
  },
  medium: {
    classes: "border-amber-500/35 bg-amber-500/12 text-amber-300",
    dotClass: "bg-amber-400",
    label: "Medium",
  },
  low: {
    classes: "border-cyan-500/35 bg-cyan-500/12 text-cyan-300",
    dotClass: "bg-cyan-400",
    label: "Low",
  },
};

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const spec = SEVERITY_MAP[severity] ?? {
    classes: "border-slate-700 bg-slate-800/80 text-slate-300",
    dotClass: "bg-slate-400",
    label: severity,
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${spec.classes}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${spec.dotClass}`} aria-hidden="true" />
      {spec.label ?? severity}
    </span>
  );
}

const INVESTIGATION_STATUS_MAP: Record<InvestigationStatus, BadgeSpec> = {
  running: {
    classes: "border-cyan-500/40 bg-cyan-500/12 text-cyan-200",
    dotClass: "bg-cyan-400",
    label: "Running",
  },
  awaiting_approval: {
    classes: "border-amber-500/40 bg-amber-500/12 text-amber-200",
    dotClass: "bg-amber-400",
    label: "Awaiting Approval",
  },
  completed: {
    classes: "border-emerald-500/35 bg-emerald-500/12 text-emerald-300",
    dotClass: "bg-emerald-400",
    label: "Completed",
  },
  failed: {
    classes: "border-rose-500/40 bg-rose-500/12 text-rose-300",
    dotClass: "bg-rose-400",
    label: "Failed",
  },
};

export function InvestigationStatusBadge({ status }: { status: InvestigationStatus }) {
  const spec = INVESTIGATION_STATUS_MAP[status] ?? {
    classes: "border-slate-700 bg-slate-800/80 text-slate-300",
    dotClass: "bg-slate-400",
    label: status,
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${spec.classes}`}
    >
      {status === "running" ? (
        <Loader2 className="h-3 w-3 animate-spin text-cyan-300" aria-hidden="true" />
      ) : (
        <span className={`h-1.5 w-1.5 rounded-full ${spec.dotClass}`} aria-hidden="true" />
      )}
      {spec.label ?? status}
    </span>
  );
}

const VERDICT_MAP: Record<InvestigationVerdict, { classes: string; label: string }> = {
  false_positive: {
    classes: "border-emerald-500/35 bg-emerald-500/12 text-emerald-300",
    label: "False Positive",
  },
  suspicious_monitor: {
    classes: "border-amber-500/35 bg-amber-500/12 text-amber-300",
    label: "Suspicious — Monitor",
  },
  confirmed_threat_contained: {
    classes: "border-orange-500/35 bg-orange-500/12 text-orange-300",
    label: "Threat Contained",
  },
  escalated_for_approval: {
    classes: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    label: "Escalated for Approval",
  },
  inconclusive: {
    classes: "border-violet-500/35 bg-violet-500/12 text-violet-300",
    label: "Inconclusive",
  },
};

export function VerdictBadge({ verdict }: { verdict: InvestigationVerdict | null }) {
  if (!verdict) {
    return (
      <span className="inline-flex items-center rounded-md border border-slate-800 bg-slate-900/70 px-2 py-0.5 text-[11px] text-slate-500">
        Pending
      </span>
    );
  }
  const spec = VERDICT_MAP[verdict] ?? {
    classes: "border-slate-700 bg-slate-800/80 text-slate-300",
    label: verdict,
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${spec.classes}`}
    >
      {spec.label}
    </span>
  );
}

const CLASSIFICATION_MAP: Record<EvidenceClassification, { classes: string; label: string }> = {
  benign_context: {
    classes: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    label: "Benign Context",
  },
  suspicious_indicator: {
    classes: "border-amber-500/35 bg-amber-500/12 text-amber-300",
    label: "Suspicious Indicator",
  },
  malicious_indicator: {
    classes: "border-rose-500/35 bg-rose-500/12 text-rose-300",
    label: "Malicious Indicator",
  },
  corroborating_telemetry: {
    classes: "border-cyan-500/35 bg-cyan-500/12 text-cyan-300",
    label: "Corroborating Telemetry",
  },
  containment_state: {
    classes: "border-violet-500/35 bg-violet-500/12 text-violet-300",
    label: "Containment State",
  },
};

export function ClassificationBadge({
  classification,
}: {
  classification: EvidenceClassification;
}) {
  const spec = CLASSIFICATION_MAP[classification] ?? {
    classes: "border-slate-700 bg-slate-800/80 text-slate-300",
    label: classification,
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${spec.classes}`}
    >
      {spec.label}
    </span>
  );
}

const POLICY_MAP: Record<PolicyDecision, { classes: string; label: string }> = {
  permitted: {
    classes: "border-emerald-500/35 bg-emerald-500/12 text-emerald-300",
    label: "Permitted",
  },
  requires_approval: {
    classes: "border-amber-500/35 bg-amber-500/12 text-amber-300",
    label: "Requires Approval",
  },
  denied: {
    classes: "border-rose-500/35 bg-rose-500/12 text-rose-300",
    label: "Policy Denied",
  },
};

export function PolicyDecisionBadge({ decision }: { decision: PolicyDecision }) {
  const spec = POLICY_MAP[decision] ?? {
    classes: "border-slate-700 bg-slate-800/80 text-slate-300",
    label: decision,
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${spec.classes}`}
    >
      {spec.label}
    </span>
  );
}

const ACTION_STATUS_MAP: Record<ActionStatus, { classes: string; label: string }> = {
  pending_approval: {
    classes: "border-amber-500/40 bg-amber-500/15 text-amber-200",
    label: "Pending Approval",
  },
  approved: {
    classes: "border-cyan-500/35 bg-cyan-500/12 text-cyan-300",
    label: "Approved",
  },
  rejected: {
    classes: "border-slate-600/60 bg-slate-800 text-slate-300",
    label: "Rejected",
  },
  executed: {
    classes: "border-sky-500/35 bg-sky-500/12 text-sky-300",
    label: "Executed",
  },
  verified: {
    classes: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300",
    label: "Verified",
  },
  denied: {
    classes: "border-rose-500/35 bg-rose-500/12 text-rose-300",
    label: "Denied",
  },
  failed: {
    classes: "border-rose-500/45 bg-rose-500/18 text-rose-200",
    label: "Execution Failed",
  },
};

export function ActionStatusBadge({ status }: { status: ActionStatus }) {
  const spec = ACTION_STATUS_MAP[status] ?? {
    classes: "border-slate-700 bg-slate-800/80 text-slate-300",
    label: status,
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold ${spec.classes}`}
    >
      {spec.label}
    </span>
  );
}

export function TestNetBadge({ label = "SIMULATED TEST-NET" }: { label?: string }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-amber-300">
      <span className="h-1.5 w-1.5 rounded-full bg-amber-400" aria-hidden="true" />
      {label}
    </span>
  );
}
