import { useMemo, useState } from "react";
import { Crosshair, ExternalLink, Radar } from "lucide-react";
import type { ThreatAlert } from "../types/threat";
import { SeverityBadge } from "./Badges";

interface SocRadarWidgetProps {
  alerts: ThreatAlert[];
  onSelect: (alert: ThreatAlert) => void;
}

interface RadarBlip {
  alert: ThreatAlert;
  x: number;
  y: number;
  color: string;
  radius: number;
}

function hashToAngle(id: number, seed: string): number {
  let h = id * 2654435761;
  for (let i = 0; i < seed.length; i++) {
    h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  }
  return ((h % 360) * Math.PI) / 180;
}

export function SocRadarWidget({ alerts, onSelect }: SocRadarWidgetProps) {
  const [hoveredBlip, setHoveredBlip] = useState<RadarBlip | null>(null);

  const blips: RadarBlip[] = useMemo(() => {
    const sample = alerts.slice(0, 22);
    return sample.map((alert, idx) => {
      const angle = hashToAngle(alert.id + idx * 17, alert.title);
      // Distance from center: High threats appear closer to core / priority zone
      const dist =
        alert.severity === "High"
          ? 34 + ((alert.id * 19 + idx * 13) % 34)
          : alert.severity === "Medium"
            ? 74 + ((alert.id * 17 + idx * 11) % 30)
            : 108 + ((alert.id * 23 + idx * 7) % 24);

      const x = 150 + Math.cos(angle) * dist;
      const y = 150 + Math.sin(angle) * dist;
      const color =
        alert.severity === "High"
          ? "#f43f5e"
          : alert.severity === "Medium"
            ? "#f59e0b"
            : "#10b981";
      const radius = alert.severity === "High" ? 5 : alert.severity === "Medium" ? 4 : 3.5;

      return { alert, x, y, color, radius };
    });
  }, [alerts]);

  const highCount = alerts.filter((a) => a.severity === "High").length;
  const activeBlip = hoveredBlip ?? blips.find((b) => b.alert.severity === "High") ?? blips[0] ?? null;

  return (
    <div className="soc-panel rounded-2xl p-5 flex flex-col justify-between h-full">
      {/* Header */}
      <div className="flex items-start justify-between gap-3 mb-2">
        <div>
          <span className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 font-semibold">
            <Radar className="h-3.5 w-3.5" />
            Live Signal Radar
          </span>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
            Threat Proximity Scope
          </h3>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/25 bg-rose-500/10 px-2.5 py-0.5 text-[10px] font-mono font-semibold text-rose-600 dark:text-rose-300 tabular-nums">
          <span className="h-1.5 w-1.5 rounded-full bg-rose-500 animate-pulse" />
          {highCount} high
        </span>
      </div>

      {/* Radar SVG */}
      <div className="relative mx-auto my-2 w-full max-w-[260px] aspect-square">
        <svg viewBox="0 0 300 300" className="w-full h-full overflow-visible">
          <defs>
            <radialGradient id="radarBg" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.16" />
              <stop offset="55%" stopColor="#0ea5e9" stopOpacity="0.06" />
              <stop offset="100%" stopColor="#0ea5e9" stopOpacity="0.0" />
            </radialGradient>
            <linearGradient id="sweepGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.38" />
            </linearGradient>
          </defs>

          {/* Background disc */}
          <circle cx="150" cy="150" r="138" fill="url(#radarBg)" />

          {/* Concentric range rings */}
          {[42, 76, 108, 138].map((r, i) => (
            <circle
              key={r}
              cx="150"
              cy="150"
              r={r}
              fill="none"
              stroke="currentColor"
              className={
                i === 0
                  ? "text-rose-500/30 dark:text-rose-400/30"
                  : "text-slate-300 dark:text-sky-400/15"
              }
              strokeWidth="1"
              strokeDasharray={i === 3 ? undefined : "3 4"}
            />
          ))}

          {/* Crosshair axes */}
          <line x1="12" y1="150" x2="288" y2="150" stroke="currentColor" className="text-slate-300/70 dark:text-sky-400/10" strokeWidth="1" />
          <line x1="150" y1="12" x2="150" y2="288" stroke="currentColor" className="text-slate-300/70 dark:text-sky-400/10" strokeWidth="1" />

          {/* Rotating sweep wedge */}
          <g className="animate-soc-radar">
            <path
              d="M 150 150 L 150 12 A 138 138 0 0 1 268 79 Z"
              fill="url(#sweepGrad)"
            />
            <line
              x1="150"
              y1="150"
              x2="150"
              y2="12"
              stroke="#38bdf8"
              strokeOpacity="0.7"
              strokeWidth="1.5"
            />
          </g>

          {/* Center core */}
          <circle cx="150" cy="150" r="4.5" fill="#3b82f6" />
          <circle cx="150" cy="150" r="10" fill="none" stroke="#3b82f6" strokeOpacity="0.35" strokeWidth="1" />

          {/* Live Threat Blips */}
          {blips.map((blip) => {
            const isSelected = activeBlip?.alert.id === blip.alert.id;
            return (
              <g
                key={blip.alert.id}
                className="cursor-pointer"
                onMouseEnter={() => setHoveredBlip(blip)}
                onClick={() => onSelect(blip.alert)}
              >
                {(blip.alert.severity === "High" || isSelected) && (
                  <circle
                    cx={blip.x}
                    cy={blip.y}
                    r={blip.radius + 5}
                    fill={blip.color}
                    fillOpacity={isSelected ? 0.35 : 0.18}
                    className="animate-pulse"
                  />
                )}
                <circle
                  cx={blip.x}
                  cy={blip.y}
                  r={isSelected ? blip.radius + 1.5 : blip.radius}
                  fill={blip.color}
                  stroke={isSelected ? "#ffffff" : "none"}
                  strokeWidth="1.5"
                />
              </g>
            );
          })}
        </svg>
      </div>

      {/* Focused Target Readout */}
      {activeBlip && (
        <button
          type="button"
          onClick={() => onSelect(activeBlip.alert)}
          className="group w-full text-left rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 p-3 transition-colors"
        >
          <div className="flex items-center justify-between gap-2 mb-1">
            <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <Crosshair className="h-3 w-3 text-sky-500" />
              Locked Signal
            </span>
            <SeverityBadge severity={activeBlip.alert.severity} />
          </div>
          <p className="text-xs font-medium text-slate-900 dark:text-slate-100 line-clamp-1 group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa] transition-colors">
            {activeBlip.alert.title}
          </p>
          <div className="flex items-center justify-between gap-2 mt-1 text-[10px] font-mono text-slate-500 dark:text-slate-400">
            <span className="truncate">
              {activeBlip.alert.threat_type} · {activeBlip.alert.source}
            </span>
            <ExternalLink className="h-3 w-3 shrink-0 opacity-60 group-hover:opacity-100" />
          </div>
        </button>
      )}
    </div>
  );
}
