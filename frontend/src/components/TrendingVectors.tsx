import { useMemo } from "react";
import { Flame } from "lucide-react";
import type { ThreatAlert } from "../types/threat";

interface TrendingVectorsProps {
  alerts: ThreatAlert[];
  activeKeyword: string;
  onSelectKeyword: (kw: string) => void;
}

export function TrendingVectors({
  alerts,
  activeKeyword,
  onSelectKeyword,
}: TrendingVectorsProps) {
  const trending = useMemo(() => {
    const counts = new Map<string, number>();
    alerts.forEach((a) => {
      const kw = (a.matched_keyword || "").trim();
      if (!kw || kw.toLowerCase() === "security advisory" || kw.toLowerCase() === "informational") {
        return;
      }
      const key = kw.startsWith("CVE-") ? kw.toUpperCase() : kw.toLowerCase();
      counts.set(key, (counts.get(key) ?? 0) + 1);
    });
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 14);
  }, [alerts]);

  if (trending.length === 0) return null;

  const maxCount = trending[0][1];

  return (
    <div className="soc-panel rounded-2xl p-4 sm:p-5 space-y-3">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-2">
          <Flame className="h-4 w-4 text-amber-500" />
          <h3 className="text-xs font-mono font-semibold uppercase tracking-[0.14em] text-slate-600 dark:text-slate-300">
            Trending Threat Vectors &amp; Keywords
          </h3>
        </div>
        <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
          Click any vector to filter live feed
        </span>
      </div>

      <div className="flex flex-wrap gap-2">
        {trending.map(([kw, count]) => {
          const isActive = activeKeyword.toLowerCase() === kw.toLowerCase();
          const isHot = count >= maxCount * 0.5;
          const isCve = kw.startsWith("CVE-");

          return (
            <button
              key={kw}
              type="button"
              onClick={() => onSelectKeyword(isActive ? "" : kw)}
              className={`group inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-mono transition-all duration-150 hover:-translate-y-0.5 ${
                isActive
                  ? "bg-[#2563eb] dark:bg-[#3b82f6] text-white border-[#2563eb] dark:border-[#3b82f6]"
                  : isCve
                    ? "bg-rose-500/10 border-rose-500/30 text-rose-700 dark:text-rose-300 hover:bg-rose-500/20"
                    : isHot
                      ? "bg-amber-500/10 border-amber-500/30 text-amber-800 dark:text-amber-300 hover:bg-amber-500/20"
                      : "bg-[#f5f7fa] dark:bg-[#181d28] border-[#d8e0ea] dark:border-white/[0.09] text-slate-700 dark:text-slate-300 hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40"
              }`}
            >
              <span className="opacity-65">#</span>
              <span className="font-medium">{kw}</span>
              <span
                className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold tabular-nums leading-none ${
                  isActive
                    ? "bg-white/20 text-white"
                    : "bg-slate-900/10 dark:bg-white/10 text-slate-600 dark:text-slate-300"
                }`}
              >
                {count}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
