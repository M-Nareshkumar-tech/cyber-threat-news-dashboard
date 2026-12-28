import { AlertTriangle, Bookmark, Globe, Shield } from "lucide-react";
import type { AnalyticsResponse } from "../types/threat";

interface KpiCardsProps {
  analytics: AnalyticsResponse;
  onCardClick?: (filter: "all" | "High" | "bookmarked") => void;
}

export function KpiCards({ analytics, onCardClick }: KpiCardsProps) {
  const highPct =
    analytics.total_threats > 0
      ? Math.round((analytics.high_risk / analytics.total_threats) * 100)
      : 0;

  const cards = [
    {
      label: "Total Alerts",
      value: analytics.total_threats,
      subtitle: `${analytics.medium_risk} medium · ${analytics.low_risk} low`,
      icon: Shield,
      dot: null as string | null,
      onClick: () => onCardClick?.("all"),
    },
    {
      label: "High Risk",
      value: analytics.high_risk,
      subtitle: `${highPct}% of total alerts`,
      icon: AlertTriangle,
      dot: "bg-rose-500",
      onClick: () => onCardClick?.("High"),
    },
    {
      label: "Bookmarked",
      value: analytics.bookmarked,
      subtitle: "Private analyst watchlist",
      icon: Bookmark,
      dot: null,
      onClick: () => onCardClick?.("bookmarked"),
    },
    {
      label: "Active Sources",
      value: analytics.active_sources,
      subtitle: analytics.mode === "live" ? "Verified live RSS feeds" : "Local sample dataset",
      icon: Globe,
      dot: analytics.mode === "live" ? "bg-emerald-500" : "bg-amber-500",
      onClick: undefined,
    },
  ];

  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
      {cards.map(({ label, value, subtitle, icon: Icon, dot, onClick }) => (
        <button
          key={label}
          type="button"
          onClick={onClick}
          className={`soc-panel rounded-xl p-3.5 sm:p-5 text-left transition-colors ${
            onClick
              ? "cursor-pointer hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40"
              : "cursor-default"
          }`}
        >
          <div className="flex items-center justify-between mb-2 sm:mb-3 gap-1">
            <span className="inline-flex items-center gap-1.5 text-[11px] sm:text-xs font-medium text-slate-500 dark:text-slate-400 truncate">
              {dot && <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dot}`} />}
              <span className="truncate">{label}</span>
            </span>
            <Icon className="h-3.5 w-3.5 sm:h-4 sm:w-4 text-slate-400 dark:text-slate-500 shrink-0" />
          </div>

          <div className="font-mono text-2xl sm:text-3xl font-semibold tabular-nums tracking-tight text-slate-900 dark:text-slate-100 leading-none">
            {value}
          </div>
          <p className="text-[10px] sm:text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-1.5 sm:mt-2 truncate">
            {subtitle}
          </p>
        </button>
      ))}
    </div>
  );
}
