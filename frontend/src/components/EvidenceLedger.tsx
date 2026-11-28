import { Database } from "lucide-react";
import type { EvidenceItemResponse } from "../types/api";
import { ClassificationBadge, TestNetBadge } from "./StatusBadges";
import { EmptyPanel } from "./StateFeedback";

export function EvidenceLedger({ items }: { items: EvidenceItemResponse[] }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="mb-4">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Database className="h-4 w-4 text-cyan-400" />
          Evidence Ledger ({items.length} unique records)
        </h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Observed facts collected from tools and deduplicated by{" "}
          <code className="font-mono text-slate-300">deduplication_key</code> to prevent
          score inflation.
        </p>
      </div>

      {items.length === 0 ? (
        <EmptyPanel
          title="No evidence items recorded"
          description="Evidence items appear once investigation tools inspect IP intel, IAM state, or telemetry."
        />
      ) : (
        <div className="space-y-3">
          {items.map((item) => {
            const isTestNet = item.structured_finding.is_test_net === true;
            return (
              <div
                key={item.evidence_id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-cyan-300">
                      {item.evidence_id}
                    </span>
                    <ClassificationBadge classification={item.classification} />
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                      {item.source_tool}
                    </span>
                    {isTestNet && <TestNetBadge />}
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    {new Date(item.timestamp).toLocaleString()}
                  </span>
                </div>

                <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-slate-400">
                  <span>event_id: {item.event_id}</span>
                  <span>dedup_key: {item.deduplication_key}</span>
                </div>

                <pre className="mt-2 max-h-52 overflow-auto rounded border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300">
                  {JSON.stringify(item.structured_finding, null, 2)}
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
