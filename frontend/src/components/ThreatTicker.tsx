import { useState } from "react";
import { Pause, Play } from "lucide-react";
import type { ThreatAlert } from "../types/threat";

interface ThreatTickerProps {
  alerts: ThreatAlert[];
  onSelect: (alert: ThreatAlert) => void;
  onViewAllHigh?: () => void;
}

export function ThreatTicker({ alerts, onSelect }: ThreatTickerProps) {
  const [paused, setPaused] = useState(false);

  const highAlerts = alerts.filter((a) => a.severity === "High");
  const tickerItems = (highAlerts.length > 0 ? highAlerts : alerts).slice(0, 6);

  if (tickerItems.length === 0) return null;

  // Duplicate list for seamless continuous marquee
  const looped = [...tickerItems, ...tickerItems];

  return (
    <div className="relative flex items-center h-9 border-b border-[#d8e0ea] dark:border-white/[0.08] bg-[#f8fafc] dark:bg-[#10141d] overflow-hidden">
      {/* Left Minimal Label */}
      <div className="relative z-20 shrink-0 h-full px-2.5 sm:px-3.5 flex items-center gap-1.5 sm:gap-2 border-r border-[#d8e0ea] dark:border-white/[0.08] bg-[#f8fafc] dark:bg-[#10141d]">
        <span className="h-1.5 w-1.5 rounded-full bg-rose-500 shrink-0" />
        <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-600 dark:text-slate-300 whitespace-nowrap">
          <span className="sm:hidden">Live</span>
          <span className="hidden sm:inline">High Priority</span>
        </span>
      </div>

      {/* Monochrome Scrolling Wire */}
      <div className="relative flex-1 overflow-hidden h-full flex items-center">
        <div className="pointer-events-none absolute left-0 top-0 bottom-0 w-8 bg-gradient-to-r from-[#f8fafc] dark:from-[#10141d] to-transparent z-10" />
        <div className="pointer-events-none absolute right-0 top-0 bottom-0 w-8 bg-gradient-to-l from-[#f8fafc] dark:from-[#10141d] to-transparent z-10" />

        <div
          className="animate-soc-marquee items-center gap-8 pl-5 pr-4"
          style={{ animationPlayState: paused ? "paused" : undefined }}
        >
          {looped.map((alert, idx) => (
            <button
              key={`${alert.id}-${idx}`}
              type="button"
              onClick={() => onSelect(alert)}
              className="inline-flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300 hover:text-[#2563eb] dark:hover:text-[#60a5fa] transition-colors whitespace-nowrap shrink-0"
            >
              <span className="font-medium max-w-[380px] truncate">{alert.title}</span>
              <span className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
                {alert.source}
              </span>
              <span className="text-slate-300 dark:text-white/15 pl-3">·</span>
            </button>
          ))}
        </div>
      </div>

      {/* Right Pause/Play Control */}
      <div className="relative z-20 shrink-0 h-full px-2 flex items-center border-l border-[#d8e0ea] dark:border-white/[0.08] bg-[#f8fafc] dark:bg-[#10141d]">
        <button
          type="button"
          onClick={() => setPaused((p) => !p)}
          title={paused ? "Resume ticker" : "Pause ticker"}
          aria-label={paused ? "Resume ticker" : "Pause ticker"}
          className="p-1.5 rounded-md text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-200/60 dark:hover:bg-white/[0.06] transition-colors"
        >
          {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
        </button>
      </div>
    </div>
  );
}
