import { useEffect, useState } from "react";
import { Clock, Maximize2, Minimize2, ShieldAlert, Wifi } from "lucide-react";

interface LiveTelemetryBarProps {
  totalAlerts: number;
  highRisk: number;
  activeSources: number;
  mode: string;
  focusMode: boolean;
  onToggleFocus: () => void;
}

function formatClocks() {
  const now = new Date();
  const utc = now.toISOString().slice(0, 19).replace("T", " ");
  const ist = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kolkata",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  })
    .format(now)
    .toUpperCase();
  return { utc, ist };
}

export function LiveTelemetryBar({
  totalAlerts,
  highRisk,
  activeSources,
  mode,
  focusMode,
  onToggleFocus,
}: LiveTelemetryBarProps) {
  const [clocks, setClocks] = useState(formatClocks);

  useEffect(() => {
    const timer = setInterval(() => {
      setClocks(formatClocks());
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const riskPct = totalAlerts > 0 ? Math.round((highRisk / totalAlerts) * 100) : 0;

  return (
    <div className="soc-panel rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
        {/* Live UTC + IST clocks */}
        <span className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-200 tabular-nums">
          <Clock className="h-3.5 w-3.5 text-sky-500" />
          <span>{clocks.utc}</span>
          <span className="text-[10px] text-slate-400 dark:text-slate-500">UTC</span>
          <span className="text-slate-300 dark:text-white/20 px-0.5">·</span>
          <span className="text-sky-600 dark:text-sky-300 font-semibold">{clocks.ist}</span>
          <span className="text-[10px] text-slate-400 dark:text-slate-500">IST</span>
        </span>

        <span className="hidden sm:inline-block h-3.5 w-px bg-slate-300/70 dark:bg-white/10" />

        {/* Stream status */}
        <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400 font-semibold">
          <Wifi className="h-3.5 w-3.5" />
          {mode === "live" ? `${activeSources} LIVE FEEDS` : "SAMPLE MODE"}
        </span>

        <span className="hidden sm:inline-block h-3.5 w-px bg-slate-300/70 dark:bg-white/10" />

        {/* High risk ratio mini meter */}
        <span className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 tabular-nums">
          <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />
          <span>
            Critical density: <strong className="text-rose-600 dark:text-rose-400">{riskPct}%</strong>
          </span>
          <span className="hidden md:inline-block w-16 h-1.5 rounded-full bg-slate-200 dark:bg-white/10 overflow-hidden">
            <span
              className="block h-full rounded-full bg-gradient-to-r from-amber-500 to-rose-500 transition-all duration-500"
              style={{ width: `${Math.min(100, Math.max(8, riskPct))}%` }}
            />
          </span>
        </span>
      </div>

      {/* Right: Focus Mode toggle */}
      <button
        type="button"
        onClick={onToggleFocus}
        title={focusMode ? "Exit Focus Mode" : "Collapse sidebar for maximum canvas"}
        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-white/10 bg-white/80 dark:bg-white/5 hover:border-sky-500/40 hover:text-sky-600 dark:hover:text-sky-400 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300 transition-colors"
      >
        {focusMode ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}
        {focusMode ? "Normal View" : "Focus Mode"}
      </button>
    </div>
  );
}
