import { useMemo, useState } from "react";
import { ArrowRight, Grid3X3, X } from "lucide-react";
import type { ThreatAlert } from "../types/threat";
import { buildMitreMatrix, type MitreTechniqueCell } from "../utils/mitreMapper";
import { SeverityBadge } from "./Badges";

interface MitreHeatmapProps {
  alerts: ThreatAlert[];
  onSelectAlert: (alert: ThreatAlert) => void;
  onFilterKeyword?: (keyword: string) => void;
}

function getCellSurface(count: number, maxCount: number, hasHigh: boolean): string {
  if (count === 0) {
    return "bg-slate-50/80 dark:bg-white/[0.02] border-[#d8e0ea]/80 dark:border-white/[0.05] text-slate-400 dark:text-slate-500";
  }
  const ratio = maxCount > 0 ? count / maxCount : 0;
  if (ratio >= 0.7) {
    return hasHigh
      ? "bg-blue-600/20 dark:bg-blue-500/25 border-blue-500/40 dark:border-blue-400/40 text-slate-900 dark:text-slate-50"
      : "bg-blue-600/15 dark:bg-blue-500/20 border-blue-500/35 dark:border-blue-400/35 text-slate-900 dark:text-slate-50";
  }
  if (ratio >= 0.35) {
    return "bg-blue-600/10 dark:bg-blue-500/15 border-blue-500/25 dark:border-blue-400/25 text-slate-900 dark:text-slate-100";
  }
  return "bg-blue-600/[0.05] dark:bg-blue-500/[0.08] border-[#d8e0ea] dark:border-white/[0.10] text-slate-800 dark:text-slate-200";
}

export function MitreHeatmap({
  alerts,
  onSelectAlert,
  onFilterKeyword,
}: MitreHeatmapProps) {
  const [highOnly, setHighOnly] = useState(false);
  const [selectedCell, setSelectedCell] = useState<MitreTechniqueCell | null>(null);

  const matrix = useMemo(
    () => buildMitreMatrix(alerts, highOnly),
    [alerts, highOnly]
  );

  // Keep selected cell fresh if filter changes
  const activeCell = useMemo(() => {
    if (!selectedCell) return null;
    for (const t of matrix.tactics) {
      const found = t.cells.find((c) => c.id === selectedCell.id);
      if (found && found.count > 0) return found;
    }
    return null;
  }, [matrix, selectedCell]);

  return (
    <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] overflow-hidden">
      {/* Header */}
      <div className="p-5 border-b border-[#d8e0ea] dark:border-white/[0.07] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="h-9 w-9 shrink-0 rounded-lg bg-blue-600/10 dark:bg-blue-500/15 flex items-center justify-center">
            <Grid3X3 className="h-4 w-4 text-[#2563eb] dark:text-[#60a5fa]" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              MITRE ATT&amp;CK Heatmap Matrix
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Live mapping of active threat intelligence alerts across 8 Enterprise ATT&amp;CK tactics. Click any technique to inspect matching incidents.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-50 dark:bg-white/[0.03] px-2.5 py-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
            {matrix.coveredTechniques}/{matrix.totalTechniques} covered
          </span>
          <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-50 dark:bg-white/[0.03] px-2.5 py-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
            {matrix.mappedAlertCount} alerts mapped
          </span>
          <div className="inline-flex rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] p-0.5 bg-slate-100 dark:bg-[#0e1118]">
            <button
              onClick={() => setHighOnly(false)}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
                !highOnly
                  ? "bg-white dark:bg-[#181d28] text-slate-900 dark:text-slate-100 shadow-sm"
                  : "text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
              }`}
            >
              All
            </button>
            <button
              onClick={() => setHighOnly(true)}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
                highOnly
                  ? "bg-white dark:bg-[#181d28] text-rose-600 dark:text-rose-400 shadow-sm"
                  : "text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
              }`}
            >
              High Only
            </button>
          </div>
        </div>
      </div>

      {/* Horizontal Scrollable Matrix Grid */}
      <div className="p-4 overflow-x-auto">
        <div className="grid grid-cols-8 gap-2 min-w-[920px]">
          {matrix.tactics.map((tactic) => (
            <div key={tactic.id} className="flex flex-col gap-2">
              {/* Tactic Column Header */}
              <div className="rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-50 dark:bg-[#0e1118] px-2.5 py-2 text-center">
                <p className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                  {tactic.id}
                </p>
                <p className="text-[11px] font-semibold text-slate-800 dark:text-slate-100 truncate mt-0.5" title={tactic.name}>
                  {tactic.shortName}
                </p>
                <p className="text-[10px] font-mono tabular-nums text-[#2563eb] dark:text-[#60a5fa] mt-0.5">
                  {tactic.totalHits} hits
                </p>
              </div>

              {/* Technique Cells */}
              {tactic.cells.map((cell) => {
                const isSelected = activeCell?.id === cell.id;
                const clickable = cell.count > 0;
                return (
                  <button
                    key={cell.id}
                    type="button"
                    disabled={!clickable}
                    onClick={() => setSelectedCell(isSelected ? null : cell)}
                    title={`${cell.id}: ${cell.name} (${cell.count} alerts · ${cell.high} high)`}
                    className={`group rounded-lg border p-2.5 text-left transition-all ${getCellSurface(
                      cell.count,
                      matrix.maxCellCount,
                      cell.high > 0
                    )} ${
                      clickable
                        ? "cursor-pointer hover:border-[#2563eb] dark:hover:border-[#3b82f6]"
                        : "cursor-default opacity-60"
                    } ${
                      isSelected
                        ? "ring-2 ring-[#2563eb] dark:ring-[#3b82f6]"
                        : ""
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[10px] font-mono font-semibold text-slate-600 dark:text-slate-300">
                        {cell.id}
                      </span>
                      <span className="inline-flex items-center gap-1 text-[11px] font-mono font-bold tabular-nums">
                        {cell.high > 0 && (
                          <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
                        )}
                        {cell.count}
                      </span>
                    </div>
                    <p className="text-[11px] font-medium leading-snug mt-1.5 line-clamp-2">
                      {cell.shortName}
                    </p>
                  </button>
                );
              })}
            </div>
          ))}
        </div>

        {/* Calm Legend */}
        <div className="flex flex-wrap items-center justify-between gap-2 mt-4 pt-3 border-t border-[#d8e0ea]/70 dark:border-white/[0.06] text-[11px] text-slate-500 dark:text-slate-400">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-slate-100 dark:bg-white/[0.04] border border-[#d8e0ea] dark:border-white/[0.10]" />
              No hits
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-blue-600/10 dark:bg-blue-500/15 border border-blue-500/25" />
              Moderate
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-blue-600/20 dark:bg-blue-500/25 border border-blue-500/40" />
              Hotspot
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-rose-500" />
              Contains High-Risk alerts
            </span>
          </div>
          <span className="font-mono text-[10px]">
            Heuristic mapping · Excludes Informational items
          </span>
        </div>
      </div>

      {/* Expandable Technique Inspector Panel */}
      {activeCell && (
        <div className="border-t border-[#d8e0ea] dark:border-white/[0.08] bg-slate-50/70 dark:bg-[#0e1118]/70 p-5 animate-fade-in">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded bg-blue-600/10 dark:bg-blue-500/15 px-2 py-0.5 text-[11px] font-mono font-semibold text-[#2563eb] dark:text-[#60a5fa]">
                  {activeCell.id}
                </span>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {activeCell.name}
                </h4>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  · {activeCell.tacticName} ({activeCell.tacticId})
                </span>
              </div>
              <div className="flex items-center gap-3 mt-1.5 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
                <span>Total: {activeCell.count}</span>
                <span className="text-rose-600 dark:text-rose-400">High: {activeCell.high}</span>
                <span className="text-amber-600 dark:text-amber-400">Medium: {activeCell.medium}</span>
                <span className="text-emerald-600 dark:text-emerald-400">Low: {activeCell.low}</span>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {onFilterKeyword && (
                <button
                  onClick={() => onFilterKeyword(activeCell.queryHint)}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-white dark:bg-[#12161f] px-3 py-1.5 text-xs font-medium text-[#2563eb] dark:text-[#60a5fa] hover:bg-blue-50 dark:hover:bg-blue-500/10 transition-colors"
                >
                  Filter in Feed
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              )}
              <button
                onClick={() => setSelectedCell(null)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-200/70 dark:hover:bg-white/[0.06]"
                aria-label="Close technique inspector"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {activeCell.alerts.slice(0, 6).map((alert) => (
              <button
                key={alert.id}
                onClick={() => onSelectAlert(alert)}
                className="rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] p-3 text-left hover:border-[#2563eb]/50 dark:hover:border-[#3b82f6]/50 transition-colors flex flex-col gap-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={alert.severity} />
                  <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate">
                    {alert.source}
                  </span>
                </div>
                <p className="text-xs font-medium text-slate-900 dark:text-slate-100 line-clamp-2 leading-snug">
                  {alert.title}
                </p>
              </button>
            ))}
          </div>
          {activeCell.alerts.length > 6 && (
            <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-2.5">
              Showing top 6 of {activeCell.alerts.length} matching alerts.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
