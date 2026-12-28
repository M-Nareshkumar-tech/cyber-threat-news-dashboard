import { useMemo } from "react";
import { Grid3x3 } from "lucide-react";
import type { ThreatAlert } from "../types/threat";

const THREAT_TYPES = ["Ransomware", "Zero-Day", "Spyware", "Phishing", "Malware", "CVE", "Data Breach", "Informational"];
const SEVERITIES: Array<"High" | "Medium" | "Low"> = ["High", "Medium", "Low"];

interface ThreatHeatmapProps {
  alerts: ThreatAlert[];
  onCellClick: (threatType: string, severity: string) => void;
}

function getCellStyle(severity: "High" | "Medium" | "Low", count: number, maxCount: number): string {
  if (count === 0) {
    return "bg-slate-100/60 dark:bg-white/[0.02] border-slate-200/70 dark:border-white/[0.05] text-slate-400 dark:text-slate-600";
  }
  const ratio = maxCount > 0 ? count / maxCount : 0;
  if (severity === "High") {
    if (ratio >= 0.65) return "bg-rose-500/40 dark:bg-rose-500/35 border-rose-500/50 text-rose-900 dark:text-rose-100 shadow-[0_0_16px_-4px_rgba(244,63,94,0.45)]";
    if (ratio >= 0.3) return "bg-rose-500/25 dark:bg-rose-500/20 border-rose-500/35 text-rose-800 dark:text-rose-200";
    return "bg-rose-500/15 dark:bg-rose-500/10 border-rose-500/25 text-rose-700 dark:text-rose-300";
  }
  if (severity === "Medium") {
    if (ratio >= 0.65) return "bg-amber-500/40 dark:bg-amber-500/30 border-amber-500/50 text-amber-950 dark:text-amber-100 shadow-[0_0_16px_-4px_rgba(245,158,11,0.4)]";
    if (ratio >= 0.3) return "bg-amber-500/25 dark:bg-amber-500/20 border-amber-500/35 text-amber-900 dark:text-amber-200";
    return "bg-amber-500/15 dark:bg-amber-500/10 border-amber-500/25 text-amber-800 dark:text-amber-300";
  }
  if (ratio >= 0.65) return "bg-emerald-500/35 dark:bg-emerald-500/30 border-emerald-500/50 text-emerald-950 dark:text-emerald-100";
  if (ratio >= 0.3) return "bg-emerald-500/20 dark:bg-emerald-500/20 border-emerald-500/30 text-emerald-900 dark:text-emerald-200";
  return "bg-emerald-500/10 dark:bg-emerald-500/10 border-emerald-500/20 text-emerald-800 dark:text-emerald-300";
}

export function ThreatHeatmap({ alerts, onCellClick }: ThreatHeatmapProps) {
  const { matrix, maxCount } = useMemo(() => {
    const counts: Record<string, Record<string, number>> = {};
    let max = 0;
    THREAT_TYPES.forEach((t) => {
      counts[t] = { High: 0, Medium: 0, Low: 0 };
    });
    alerts.forEach((a) => {
      if (counts[a.threat_type] && a.severity in counts[a.threat_type]) {
        counts[a.threat_type][a.severity] += 1;
        if (counts[a.threat_type][a.severity] > max) {
          max = counts[a.threat_type][a.severity];
        }
      }
    });
    return { matrix: counts, maxCount: max };
  }, [alerts]);

  return (
    <div className="soc-panel rounded-2xl p-5 flex flex-col justify-between h-full">
      <div className="flex items-start justify-between gap-3 mb-4">
        <div>
          <span className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 font-semibold">
            <Grid3x3 className="h-3.5 w-3.5" />
            Correlation Matrix
          </span>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
            Threat Type × Severity Heatmap
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Click any cell to drill directly into matching alerts
          </p>
        </div>
        <span className="hidden sm:inline-flex rounded-md border border-slate-200 dark:border-white/10 bg-slate-100/80 dark:bg-white/5 px-2 py-0.5 text-[10px] font-mono text-slate-600 dark:text-slate-300 tabular-nums">
          peak {maxCount}
        </span>
      </div>

      {/* Heatmap Grid */}
      <div className="overflow-x-auto">
        <div className="min-w-[380px] space-y-2">
          {/* Column Headers */}
          <div className="grid grid-cols-[118px_repeat(3,1fr)] gap-2 px-1">
            <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 dark:text-slate-500">
              Category
            </span>
            {SEVERITIES.map((sev) => (
              <span
                key={sev}
                className="text-center text-[10px] font-mono font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400"
              >
                {sev}
              </span>
            ))}
          </div>

          {/* Rows */}
          {THREAT_TYPES.map((type) => (
            <div key={type} className="grid grid-cols-[118px_repeat(3,1fr)] gap-2 items-center">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300 truncate pr-1">
                {type}
              </span>
              {SEVERITIES.map((sev) => {
                const count = matrix[type]?.[sev] ?? 0;
                const cellClass = getCellStyle(sev, count, maxCount);
                return (
                  <button
                    key={`${type}-${sev}`}
                    type="button"
                    disabled={count === 0}
                    onClick={() => onCellClick(type, sev)}
                    title={`${type} · ${sev}: ${count} alert${count !== 1 ? "s" : ""}`}
                    className={`rounded-lg border py-2.5 px-2 text-center font-mono text-xs font-bold tabular-nums transition-all duration-150 ${cellClass} ${
                      count > 0
                        ? "cursor-pointer hover:scale-[1.04] hover:ring-1 hover:ring-white/30"
                        : "cursor-default"
                    }`}
                  >
                    {count}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </div>

      {/* Legend */}
      <div className="mt-4 pt-3 border-t border-slate-200/70 dark:border-white/[0.06] flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400">
        <span>Intensity scales with alert concentration</span>
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-sm bg-rose-500/70" /> High
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-sm bg-amber-500/70" /> Med
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-sm bg-emerald-500/70" /> Low
          </span>
        </div>
      </div>
    </div>
  );
}
