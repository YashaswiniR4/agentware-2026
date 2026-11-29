import type { SeverityLevel } from "../types/api";

export interface ScoreTierStyle {
  label: string;
  stroke: string;
  glow: string;
  textClass: string;
  pillClass: string;
  segmentClass: string;
}

export function getScoreTierStyle(score: number | null): ScoreTierStyle {
  if (score === null || Number.isNaN(score)) {
    return {
      label: "Unscored",
      stroke: "#475569",
      glow: "rgba(71, 85, 105, 0.2)",
      textClass: "text-slate-400",
      pillClass: "border-slate-700/80 bg-slate-800/70 text-slate-300",
      segmentClass: "bg-slate-600",
    };
  }
  if (score >= 75) {
    return {
      label: "Critical Risk",
      stroke: "#f43f5e",
      glow: "rgba(244, 63, 94, 0.35)",
      textClass: "text-rose-400",
      pillClass: "border-rose-500/35 bg-rose-500/15 text-rose-300",
      segmentClass: "bg-rose-500",
    };
  }
  if (score >= 50) {
    return {
      label: "High Risk",
      stroke: "#f97316",
      glow: "rgba(249, 115, 22, 0.35)",
      textClass: "text-orange-400",
      pillClass: "border-orange-500/35 bg-orange-500/15 text-orange-300",
      segmentClass: "bg-orange-500",
    };
  }
  if (score >= 25) {
    return {
      label: "Elevated",
      stroke: "#f59e0b",
      glow: "rgba(245, 158, 11, 0.32)",
      textClass: "text-amber-300",
      pillClass: "border-amber-500/35 bg-amber-500/15 text-amber-300",
      segmentClass: "bg-amber-400",
    };
  }
  return {
    label: "Low Risk",
    stroke: "#10b981",
    glow: "rgba(16, 185, 129, 0.3)",
    textClass: "text-emerald-400",
    pillClass: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300",
    segmentClass: "bg-emerald-500",
  };
}

interface ThreatScoreGaugeProps {
  score: number | null;
  caption?: string;
  size?: "sm" | "md" | "lg";
}

export function ThreatScoreGauge({
  score,
  caption = "Deterministic Score",
  size = "md",
}: ThreatScoreGaugeProps) {
  const clamped =
    score === null || Number.isNaN(score) ? null : Math.max(0, Math.min(100, Math.round(score)));
  const tier = getScoreTierStyle(clamped);

  const dims =
    size === "sm"
      ? { width: 152, height: 122, valueText: "text-2xl", subText: "text-[11px]" }
      : size === "lg"
      ? { width: 210, height: 168, valueText: "text-4xl", subText: "text-xs" }
      : { width: 178, height: 142, valueText: "text-3xl", subText: "text-xs" };

  // 270-degree sweep arc centered at (100, 92) with radius 70 from 135 deg to 45 deg clockwise
  const arcPath = "M 50.5 141.5 A 70 70 0 1 1 149.5 141.5";
  const ticks = [0, 25, 50, 75, 100];

  return (
    <div className="flex flex-col items-center">
      <div className="relative flex items-center justify-center" style={{ width: dims.width, height: dims.height }}>
        <svg
          viewBox="0 0 200 162"
          className="h-full w-full overflow-visible"
          role="img"
          aria-label={
            clamped === null
              ? `${caption}: unscored`
              : `${caption}: ${clamped} out of 100 (${tier.label})`
          }
        >
          <defs>
            <filter id="soc-gauge-glow" x="-25%" y="-25%" width="150%" height="150%">
              <feDropShadow dx="0" dy="0" stdDeviation="4" floodColor={tier.glow} floodOpacity="0.9" />
            </filter>
          </defs>

          {/* Subtle tick markers at 0, 25, 50, 75, 100 */}
          {ticks.map((tick) => {
            const deg = 135 + (tick / 100) * 270;
            const rad = (deg * Math.PI) / 180;
            const x1 = 100 + 81 * Math.cos(rad);
            const y1 = 92 + 81 * Math.sin(rad);
            const x2 = 100 + 86 * Math.cos(rad);
            const y2 = 92 + 86 * Math.sin(rad);
            return (
              <line
                key={tick}
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="rgba(148, 163, 184, 0.35)"
                strokeWidth="1.5"
                strokeLinecap="round"
              />
            );
          })}

          {/* Track arc */}
          <path
            d={arcPath}
            fill="none"
            stroke="rgba(30, 41, 59, 0.9)"
            strokeWidth="12"
            strokeLinecap="round"
            pathLength={100}
          />

          {/* Inner subtle ring */}
          <path
            d="M 60.4 131.6 A 56 56 0 1 1 139.6 131.6"
            fill="none"
            stroke="rgba(56, 189, 248, 0.1)"
            strokeWidth="1"
            strokeDasharray="2 4"
          />

          {/* Active score arc */}
          {clamped !== null && clamped > 0 && (
            <path
              d={arcPath}
              fill="none"
              stroke={tier.stroke}
              strokeWidth="12"
              strokeLinecap="round"
              pathLength={100}
              strokeDasharray={`${clamped} 100`}
              filter="url(#soc-gauge-glow)"
              className="transition-all duration-500 ease-out"
            />
          )}
        </svg>

        {/* Center readout */}
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center pt-3">
          <div className={`font-mono font-semibold tracking-tight ${dims.valueText} ${tier.textClass}`}>
            {clamped ?? "—"}
          </div>
          <div className={`font-mono text-slate-500 ${dims.subText}`}>/ 100</div>
          <span
            className={`mt-1.5 inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${tier.pillClass}`}
          >
            {tier.label}
          </span>
        </div>
      </div>
      <span className="mt-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
        {caption}
      </span>
    </div>
  );
}

interface SegmentedScoreBarProps {
  score: number | null;
  showValue?: boolean;
  segments?: number;
}

export function SegmentedScoreBar({
  score,
  showValue = true,
  segments = 10,
}: SegmentedScoreBarProps) {
  const clamped =
    score === null || Number.isNaN(score) ? null : Math.max(0, Math.min(100, Math.round(score)));
  const tier = getScoreTierStyle(clamped);
  const litCount =
    clamped === null || clamped === 0 ? 0 : Math.min(segments, Math.ceil((clamped / 100) * segments));

  return (
    <div className="inline-flex items-center gap-2.5" title={clamped === null ? "No score yet" : `Threat score ${clamped}/100`}>
      <div className="flex items-center gap-0.5" aria-hidden="true">
        {Array.from({ length: segments }, (_, index) => {
          const isLit = index < litCount;
          return (
            <span
              key={index}
              className={`h-3 w-1.5 rounded-[2px] transition-colors ${
                isLit ? tier.segmentClass : "bg-slate-800/90"
              }`}
            />
          );
        })}
      </div>
      {showValue && (
        <span className={`font-mono text-xs font-semibold tabular-nums ${tier.textClass}`}>
          {clamped ?? "—"}
        </span>
      )}
    </div>
  );
}

interface ConfidenceMeterProps {
  confidence: number | null;
}

export function ConfidenceMeter({ confidence }: ConfidenceMeterProps) {
  if (confidence === null || Number.isNaN(confidence)) {
    return <span className="font-mono text-xs text-slate-500">—</span>;
  }
  const pct = Math.max(0, Math.min(100, Math.round(confidence * 100)));
  const barColor =
    pct >= 75 ? "bg-cyan-400" : pct >= 50 ? "bg-sky-400" : "bg-amber-400";
  const textColor =
    pct >= 75 ? "text-cyan-300" : pct >= 50 ? "text-sky-300" : "text-amber-300";

  return (
    <div className="inline-flex items-center gap-2">
      <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full rounded-full transition-all duration-300 ${barColor}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className={`font-mono text-xs font-medium tabular-nums ${textColor}`}>{pct}%</span>
    </div>
  );
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

interface SeverityDistributionBarProps {
  counts: SeverityCounts;
  activeFilter?: SeverityLevel | "all";
  onSelectSeverity?: (level: SeverityLevel | "all") => void;
}

const SEVERITY_META: {
  key: SeverityLevel;
  label: string;
  barClass: string;
  dotClass: string;
  textClass: string;
}[] = [
  {
    key: "critical",
    label: "Critical",
    barClass: "bg-rose-500",
    dotClass: "bg-rose-400",
    textClass: "text-rose-300",
  },
  {
    key: "high",
    label: "High",
    barClass: "bg-orange-500",
    dotClass: "bg-orange-400",
    textClass: "text-orange-300",
  },
  {
    key: "medium",
    label: "Medium",
    barClass: "bg-amber-400",
    dotClass: "bg-amber-300",
    textClass: "text-amber-200",
  },
  {
    key: "low",
    label: "Low",
    barClass: "bg-cyan-500",
    dotClass: "bg-cyan-400",
    textClass: "text-cyan-300",
  },
];

export function SeverityDistributionBar({
  counts,
  activeFilter = "all",
  onSelectSeverity,
}: SeverityDistributionBarProps) {
  const total = counts.critical + counts.high + counts.medium + counts.low;

  return (
    <div className="space-y-3">
      <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-800/90 p-0.5">
        {total === 0 ? (
          <div className="h-full w-full rounded-full bg-slate-800" />
        ) : (
          SEVERITY_META.map((item) => {
            const count = counts[item.key];
            if (count === 0) return null;
            const widthPct = (count / total) * 100;
            return (
              <div
                key={item.key}
                style={{ width: `${widthPct}%` }}
                className={`h-full first:rounded-l-full last:rounded-r-full transition-all duration-300 ${item.barClass}`}
                title={`${item.label}: ${count} (${Math.round(widthPct)}%)`}
              />
            );
          })
        )}
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {SEVERITY_META.map((item) => {
          const count = counts[item.key];
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          const isSelected = activeFilter === item.key;

          if (onSelectSeverity) {
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onSelectSeverity(isSelected ? "all" : item.key)}
                className={`flex items-center justify-between rounded-lg border px-2.5 py-2 text-left transition-colors ${
                  isSelected
                    ? "border-cyan-500/45 bg-cyan-500/10"
                    : "border-slate-800/90 bg-slate-900/60 hover:border-slate-700 hover:bg-slate-800/50"
                }`}
              >
                <span className="flex items-center gap-2 text-xs text-slate-300">
                  <span className={`h-2 w-2 rounded-full ${item.dotClass}`} />
                  {item.label}
                </span>
                <span className="font-mono text-xs font-semibold text-slate-100">
                  {count}
                  <span className="ml-1 text-[10px] font-normal text-slate-500">{pct}%</span>
                </span>
              </button>
            );
          }

          return (
            <div
              key={item.key}
              className="flex items-center justify-between rounded-lg border border-slate-800/90 bg-slate-900/60 px-2.5 py-2"
            >
              <span className="flex items-center gap-2 text-xs text-slate-300">
                <span className={`h-2 w-2 rounded-full ${item.dotClass}`} />
                {item.label}
              </span>
              <span className={`font-mono text-xs font-semibold ${item.textClass}`}>
                {count}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
