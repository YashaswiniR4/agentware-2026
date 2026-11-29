import { useMemo, useState } from "react";
import { Database, Filter, Hash } from "lucide-react";
import type { EvidenceClassification, EvidenceItemResponse } from "../types/api";
import { ClassificationBadge, TestNetBadge } from "./StatusBadges";
import { EmptyPanel } from "./StateFeedback";

function isSimulatedFinding(item: EvidenceItemResponse): boolean {
  const serialized = JSON.stringify(item.structured_finding);
  return (
    serialized.includes("198.51.100.") ||
    serialized.includes("203.0.113.") ||
    serialized.includes("192.0.2.") ||
    serialized.includes('"is_test_net":1') ||
    serialized.includes('"is_test_net":true') ||
    item.source_tool.startsWith("sim_") ||
    item.source_tool.includes("threat_intel")
  );
}

export function EvidenceLedger({
  evidenceItems,
}: {
  evidenceItems: EvidenceItemResponse[];
}) {
  const [filterClass, setFilterClass] = useState<EvidenceClassification | "all">("all");

  const distinctTools = useMemo(
    () => Array.from(new Set(evidenceItems.map((i) => i.source_tool))),
    [evidenceItems]
  );

  const filteredItems = useMemo(() => {
    if (filterClass === "all") return evidenceItems;
    return evidenceItems.filter((item) => item.classification === filterClass);
  }, [evidenceItems, filterClass]);

  if (evidenceItems.length === 0) {
    return (
      <EmptyPanel
        title="No Corroborating Evidence Collected"
        description="Evidence items recorded by read-only telemetry, IAM, session, and firewall lookup tools will appear here."
      />
    );
  }

  return (
    <section className="soc-panel rounded-2xl p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
              <Database className="h-3 w-3" />
              Observed Evidence Ledger
            </span>
            <span className="font-mono text-xs text-slate-400">
              {evidenceItems.length} item{evidenceItems.length === 1 ? "" : "s"} &middot;{" "}
              {distinctTools.length} source{distinctTools.length === 1 ? "" : "s"}
            </span>
          </div>
          <h3 className="mt-1.5 text-base font-semibold text-slate-100">
            Deduplicated Tool Observations
          </h3>
        </div>

        <div className="flex items-center gap-2">
          <Filter className="h-3.5 w-3.5 text-slate-400" />
          <label htmlFor="evidence-class-filter" className="sr-only">
            Filter evidence by classification
          </label>
          <select
            id="evidence-class-filter"
            value={filterClass}
            onChange={(e) =>
              setFilterClass(e.target.value as EvidenceClassification | "all")
            }
            className="rounded-lg border border-slate-700/90 bg-slate-950/90 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/25"
          >
            <option value="all">All classifications ({evidenceItems.length})</option>
            <option value="malicious_indicator">Malicious Indicator</option>
            <option value="suspicious_indicator">Suspicious Indicator</option>
            <option value="corroborating_telemetry">Corroborating Telemetry</option>
            <option value="benign_context">Benign Context</option>
            <option value="containment_state">Containment State</option>
          </select>
        </div>
      </div>

      <div className="mt-4 space-y-3">
        {filteredItems.map((item) => {
          const simulated = isSimulatedFinding(item);
          return (
            <article
              key={item.evidence_id}
              className="rounded-xl border border-slate-800/90 bg-[#080e1d]/90 p-4 transition-colors hover:border-slate-700"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <ClassificationBadge classification={item.classification} />
                  <span className="rounded-md border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                    {item.source_tool}
                  </span>
                  {simulated && <TestNetBadge />}
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  {new Date(item.timestamp).toLocaleString()}
                </span>
              </div>

              <div className="mt-2.5 flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
                <span>
                  ID: <code className="font-mono text-slate-300">{item.evidence_id}</code>
                </span>
                <span className="inline-flex items-center gap-1">
                  <Hash className="h-3 w-3 text-slate-500" />
                  Dedup Key:{" "}
                  <code className="font-mono text-slate-300">{item.deduplication_key}</code>
                </span>
              </div>

              <pre className="mt-3 max-h-60 overflow-auto rounded-lg border border-slate-800/90 bg-slate-950/90 p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                {JSON.stringify(item.structured_finding, null, 2)}
              </pre>
            </article>
          );
        })}
      </div>
    </section>
  );
}
