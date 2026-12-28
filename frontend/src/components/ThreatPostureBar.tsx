import { ShieldAlert, Zap } from "lucide-react";
import type { AnalyticsResponse } from "../types/threat";

interface ThreatPostureBarProps {
  analytics: AnalyticsResponse;
  onQuickFilterType: (type: string) => void;
}

function computeRiskScore(analytics: AnalyticsResponse): number {
  const total = analytics.total_threats || 1;
  const weighted =
    analytics.high_risk * 100 + analytics.medium_risk * 55 + analytics.low_risk * 20;
  const base = weighted / total;

  // Add slight elevation for Zero-Day and Ransomware presence
  const zeroDay = analytics.by_type.find((t) => t.name === "Zero-Day")?.value ?? 0;
  const ransomware = analytics.by_type.find((t) => t.name === "Ransomware")?.value ?? 0;
  const bonus = Math.min(16, zeroDay * 3 + ransomware * 1.5);

  return Math.max(10, Math.min(99, Math.round(base + bonus)));
}

function getPostureMeta(score: number) {
  if (score >= 80) {
    return {
      label: "CRITICAL",
      desc: "Active high-severity threats detected — immediate triage advised.",
      color: "#f43f5e",
      badgeClass: "bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30",
      glowClass: "from-rose-500/15 via-rose-500/5 to-transparent",
    };
  }
  if (score >= 60) {
    return {
      label: "ELEVATED",
      desc: "Sustained ransomware, CVE, or zero-day activity across tracked feeds.",
      color: "#f59e0b",
      badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
      glowClass: "from-amber-500/15 via-amber-500/5 to-transparent",
    };
  }
  if (score >= 38) {
    return {
      label: "GUARDED",
      desc: "Moderate advisory volume — maintain routine patch and phishing vigilance.",
      color: "#38bdf8",
      badgeClass: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
      glowClass: "from-sky-500/15 via-sky-500/5 to-transparent",
    };
  }
  return {
    label: "LOW",
    desc: "Predominantly informational advisories and defensive hardening guidance.",
    color: "#10b981",
    badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    glowClass: "from-emerald-500/15 via-emerald-500/5 to-transparent",
  };
}

export function ThreatPostureBar({ analytics, onQuickFilterType }: ThreatPostureBarProps) {
  const score = computeRiskScore(analytics);
  const posture = getPostureMeta(score);

  // SVG semicircular arc calculations
  const radius = 38;
  const circumference = Math.PI * radius; // semicircle
  const dashOffset = circumference - (score / 100) * circumference;

  return (
    <div
      className={`soc-panel soc-panel-hover animate-fade-up rounded-2xl p-5 bg-gradient-to-r ${posture.glowClass} flex flex-col lg:flex-row lg:items-center justify-between gap-5 relative overflow-hidden`}
    >
      {/* Ambient breathing glow orb behind gauge */}
      <div
        className="pointer-events-none absolute -left-8 -top-10 h-36 w-36 rounded-full blur-3xl animate-soc-breathe"
        style={{ backgroundColor: `${posture.color}28` }}
      />
      {/* Left: Arc Gauge + Status */}
      <div className="flex items-center gap-5 min-w-0">
        <div className="relative w-[104px] h-[62px] shrink-0 flex items-end justify-center">
          <svg viewBox="0 0 100 58" className="w-full h-full overflow-visible">
            {/* Track */}
            <path
              d="M 12 50 A 38 38 0 0 1 88 50"
              fill="none"
              stroke="currentColor"
              className="text-slate-200 dark:text-white/10"
              strokeWidth="9"
              strokeLinecap="round"
            />
            {/* Active Arc */}
            <path
              d="M 12 50 A 38 38 0 0 1 88 50"
              fill="none"
              stroke={posture.color}
              strokeWidth="9"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              style={{
                transition: "stroke-dashoffset 700ms cubic-bezier(0.16, 1, 0.3, 1)",
                filter: `drop-shadow(0 0 8px ${posture.color}66)`,
              }}
            />
          </svg>
          <div className="absolute bottom-0 text-center">
            <span className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-50 leading-none">
              {score}
            </span>
            <span className="block text-[9px] font-mono uppercase tracking-widest text-slate-500 dark:text-slate-400">
              Index
            </span>
          </div>
        </div>

        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase tracking-[0.14em] text-slate-500 dark:text-slate-400 font-semibold">
              <ShieldAlert className="h-3.5 w-3.5 text-sky-500" />
              Global Threat Posture
            </span>
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-mono font-bold tracking-wider ${posture.badgeClass}`}
            >
              <Zap className="h-2.5 w-2.5" />
              {posture.label}
            </span>
          </div>
          <p className="text-xs sm:text-[13px] text-slate-700 dark:text-slate-300 leading-snug">
            {posture.desc}
          </p>
        </div>
      </div>

      {/* Right: One-click Threat Category Quick Filters */}
      <div className="flex flex-wrap items-center gap-1.5 lg:justify-end">
        {analytics.by_type.map((t) => (
          <button
            key={t.name}
            type="button"
            onClick={() => onQuickFilterType(t.name)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-white/10 bg-white/80 dark:bg-white/5 hover:border-sky-500/40 hover:bg-sky-500/10 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 dark:text-slate-200 transition-all duration-150"
          >
            <span
              className="h-2 w-2 rounded-full shrink-0"
              style={{ backgroundColor: t.color }}
            />
            <span>{t.name}</span>
            <span className="font-mono tabular-nums text-[10px] text-slate-500 dark:text-slate-400">
              {t.value}
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}
