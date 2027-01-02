import { useEffect, useState } from "react";
import { Clock, Download, FileJson, FileText, Layers } from "lucide-react";
import type { AnalyticsResponse, NavTab, UserProfile } from "../types/threat";

interface OverviewHeroProps {
  analytics: AnalyticsResponse;
  user: UserProfile | null;
  stackCount: number;
  stackMatchCount: number;
  onNavigate: (tab: NavTab) => void;
  onExportCsv: () => void;
  onExportStix: () => void;
  onOpenBrief: () => void;
  onOpenStack: () => void;
}

function computeRiskScore(analytics: AnalyticsResponse): number {
  const total = analytics.total_threats || 1;
  const weighted =
    analytics.high_risk * 100 + analytics.medium_risk * 55 + analytics.low_risk * 20;
  const zeroDay = analytics.by_type.find((t) => t.name === "Zero-Day")?.value ?? 0;
  const ransomware = analytics.by_type.find((t) => t.name === "Ransomware")?.value ?? 0;
  const bonus = Math.min(16, zeroDay * 3 + ransomware * 1.5);
  return Math.max(10, Math.min(99, Math.round(weighted / total + bonus)));
}

function getPostureLabel(score: number): { label: string; dot: string } {
  if (score >= 80) return { label: "Critical", dot: "bg-rose-500" };
  if (score >= 60) return { label: "Elevated", dot: "bg-amber-500" };
  if (score >= 38) return { label: "Guarded", dot: "bg-[#3b82f6]" };
  return { label: "Low", dot: "bg-emerald-500" };
}

function formatClocks() {
  const now = new Date();
  const utc = now.toISOString().slice(11, 19);
  const ist = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kolkata",
    hour: "2-digit",
    minute: "2-digit",
    hour12: true,
  })
    .format(now)
    .toUpperCase();
  return { utc, ist };
}

export function OverviewHero({
  analytics,
  user,
  stackCount,
  stackMatchCount,
  onExportCsv,
  onExportStix,
  onOpenBrief,
  onOpenStack,
}: OverviewHeroProps) {
  const [clocks, setClocks] = useState(formatClocks);

  useEffect(() => {
    const timer = setInterval(() => setClocks(formatClocks()), 1000);
    return () => clearInterval(timer);
  }, []);

  const score = computeRiskScore(analytics);
  const posture = getPostureLabel(score);
  const isLive = analytics.mode === "live";

  return (
    <div className="soc-panel relative overflow-hidden rounded-xl px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
      {/* Subtle bespoke SOC network background visual */}
      <img
        src="/images/soc-hero-banner.jpg"
        alt=""
        aria-hidden="true"
        loading="eager"
        decoding="async"
        className="pointer-events-none select-none absolute inset-y-0 right-0 h-full w-full sm:w-2/3 object-cover object-right opacity-[0.12] dark:opacity-[0.38] transition-opacity"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-gradient-to-r from-white via-white/95 to-white/70 dark:from-[#12161f] dark:via-[#12161f]/90 dark:to-[#12161f]/40"
      />

      {/* Left: Calm Greeting + Meta Row (Live status · UTC/IST · Posture Index) */}
      <div className="relative z-10 min-w-0 space-y-1.5">
        <p className="sm:hidden text-[10px] font-mono uppercase tracking-[0.12em] text-[#2563eb] dark:text-[#60a5fa] font-medium">
          Cyber Threat News Dashboard · Naresh Kumar M
        </p>
        <div className="flex flex-wrap items-center gap-2.5 sm:gap-3">
          <h2 className="font-display text-lg sm:text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {user ? `Welcome back, ${user.username}` : "Security Overview"}
          </h2>

          {/* Posture Index Badge */}
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] px-2.5 py-0.5 text-[11px] font-mono tabular-nums text-slate-700 dark:text-slate-300">
            <span className={`h-1.5 w-1.5 rounded-full ${posture.dot}`} />
            <span>Posture</span>
            <strong className="text-slate-900 dark:text-slate-100">{score}</strong>
            <span className="text-slate-400 dark:text-slate-500">· {posture.label}</span>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
          <span className="inline-flex items-center gap-1.5">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                isLive ? "bg-emerald-500" : "bg-amber-500"
              }`}
            />
            {isLive ? `${analytics.active_sources} live sources` : "Offline sample mode"}
          </span>
          <span className="text-slate-300 dark:text-white/15">·</span>
          <span className="inline-flex items-center gap-1.5">
            <Clock className="h-3 w-3 opacity-70" />
            <span>{clocks.utc} UTC</span>
            <span className="text-slate-300 dark:text-white/15">/</span>
            <span>{clocks.ist} IST</span>
          </span>
        </div>
      </div>

      {/* Right: Symmetrical 2x2 Grid on Mobile, Inline Row on Desktop */}
      <div className="relative z-10 grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 shrink-0 w-full lg:w-auto">
        <button
          type="button"
          onClick={onOpenStack}
          className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 sm:py-1.5 text-xs font-medium transition-colors ${
            stackCount > 0 && stackMatchCount > 0
              ? "border-blue-500/30 bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa] hover:bg-blue-600/15"
              : "border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:bg-slate-100 dark:hover:bg-[#1f2634] text-slate-700 dark:text-slate-200"
          }`}
        >
          <Layers className="h-3.5 w-3.5" />
          <span>My Stack</span>
          {stackCount > 0 && (
            <span className="font-mono tabular-nums text-[10px] opacity-85">
              ({stackMatchCount})
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={onOpenBrief}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:bg-slate-100 dark:hover:bg-[#1f2634] px-3 py-2 sm:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
        >
          <FileText className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
          Executive Brief
        </button>

        <button
          type="button"
          onClick={onExportCsv}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:bg-slate-100 dark:hover:bg-[#1f2634] px-3 py-2 sm:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
        >
          <Download className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
          Export CSV
        </button>

        <button
          type="button"
          onClick={onExportStix}
          title="Download OASIS STIX 2.1 JSON Threat Bundle"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:bg-slate-100 dark:hover:bg-[#1f2634] px-3 py-2 sm:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
        >
          <FileJson className="h-3.5 w-3.5 text-[#2563eb] dark:text-[#60a5fa]" />
          STIX 2.1
        </button>
      </div>
    </div>
  );
}
