import { useMemo } from "react";
import { Radio } from "lucide-react";
import type { ThreatAlert } from "../types/threat";

interface SourceHealthStripProps {
  alerts: ThreatAlert[];
  onSelectSource: (source: string) => void;
}

export function SourceHealthStrip({ alerts, onSelectSource }: SourceHealthStripProps) {
  const sources = useMemo(() => {
    const map = new Map<string, { name: string; total: number; high: number; latest: string }>();
    alerts.forEach((a) => {
      const existing = map.get(a.source);
      if (!existing) {
        map.set(a.source, {
          name: a.source,
          total: 1,
          high: a.severity === "High" ? 1 : 0,
          latest: a.published_at,
        });
      } else {
        existing.total += 1;
        if (a.severity === "High") existing.high += 1;
        if (a.published_at > existing.latest) existing.latest = a.published_at;
      }
    });
    return Array.from(map.values()).sort((a, b) => b.total - a.total);
  }, [alerts]);

  if (sources.length === 0) return null;

  return (
    <div className="soc-panel rounded-2xl p-4 sm:p-5 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Radio className="h-3.5 w-3.5 text-emerald-500 animate-pulse" />
          <h3 className="text-xs font-mono font-semibold uppercase tracking-[0.14em] text-slate-600 dark:text-slate-300">
            Live Source Telemetry
          </h3>
        </div>
        <span className="text-[11px] font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
          {sources.length}/{sources.length} streams online
        </span>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-7 gap-2.5">
        {sources.map((src) => {
          const highPct = src.total > 0 ? Math.round((src.high / src.total) * 100) : 0;
          return (
            <button
              key={src.name}
              type="button"
              onClick={() => onSelectSource(src.name)}
              title={`Filter Threat Feed by ${src.name}`}
              className="group text-left rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 p-3 transition-colors"
            >
              <div className="flex items-center justify-between gap-1.5 mb-2">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 shrink-0" />
                <span className="text-[10px] font-mono tabular-nums font-semibold text-slate-500 dark:text-slate-400">
                  {src.total}
                </span>
              </div>
              <p className="text-[11px] font-semibold text-slate-800 dark:text-slate-100 truncate group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa] transition-colors">
                {src.name}
              </p>
              {/* High-risk ratio mini bar */}
              <div className="mt-2 h-1 w-full rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    highPct >= 40
                      ? "bg-rose-500"
                      : highPct >= 20
                        ? "bg-amber-500"
                        : "bg-emerald-500"
                  }`}
                  style={{ width: `${Math.max(12, highPct)}%` }}
                />
              </div>
              <p className="mt-1 text-[9px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {src.high} high ({highPct}%)
              </p>
            </button>
          );
        })}
      </div>
    </div>
  );
}
