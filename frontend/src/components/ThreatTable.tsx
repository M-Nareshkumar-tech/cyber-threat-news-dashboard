import { Fragment, useEffect, useMemo, useState } from "react";
import { Bookmark, ChevronDown, ChevronRight, Clock, ExternalLink, GitMerge, Layers, LayoutGrid, List, ShieldAlert } from "lucide-react";
import type { ThreatAlert } from "../types/threat";
import { SeverityBadge, ThreatTypeBadge } from "./Badges";
import { matchAlertToStack } from "../utils/stackMatcher";
import { clusterAlerts } from "../utils/storyClusterer";
import { TRIAGE_META, type TriageMap } from "../utils/triageStore";

const KEV_CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

function findKevHit(alert: ThreatAlert, kevCveIds?: Set<string>): string | null {
  if (!kevCveIds || kevCveIds.size === 0) return null;
  const matches = `${alert.title} ${alert.summary}`.match(KEV_CVE_RE);
  if (!matches) return null;
  for (const m of matches) {
    const upper = m.toUpperCase();
    if (kevCveIds.has(upper)) return upper;
  }
  return null;
}

interface ThreatTableProps {
  alerts: ThreatAlert[];
  title?: string;
  stackItems?: string[];
  kevCveIds?: Set<string>;
  triageMap?: TriageMap;
  onSelect: (alert: ThreatAlert) => void;
  onToggleBookmark: (id: number) => void;
}

function formatRelativeTime(isoDate: string, nowMs: number): string {
  const dt = new Date(isoDate);
  if (Number.isNaN(dt.getTime())) return "—";
  const diffMs = nowMs - dt.getTime();

  // Future scheduled item (e.g., upcoming virtual event / webinar)
  if (diffMs < -60000) {
    const futureDays = Math.ceil(Math.abs(diffMs) / 86400000);
    if (futureDays <= 1) return "Tomorrow";
    if (futureDays < 30) return `In ${futureDays}d`;
    return dt.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
  }

  const mins = Math.floor(Math.max(0, diffMs) / 60000);
  if (mins < 1) return "Just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 7) return `${days}d ago`;
  return dt.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export function ThreatTable({
  alerts,
  title = "Threat Alerts Feed",
  stackItems = [],
  kevCveIds,
  triageMap,
  onSelect,
  onToggleBookmark,
}: ThreatTableProps) {
  const [viewMode, setViewMode] = useState<"table" | "grid">(() =>
    typeof window !== "undefined" && window.innerWidth < 768 ? "grid" : "table"
  );
  const [groupSimilar, setGroupSimilar] = useState(true);
  const [expandedClusters, setExpandedClusters] = useState<Set<string>>(new Set());
  const [visibleCount, setVisibleCount] = useState(30);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Refresh relative timestamps every 30s so "1m ago" ticks live
  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    setVisibleCount(30);
  }, [alerts.length, title, groupSimilar]);

  const clusters = useMemo(
    () => (groupSimilar ? clusterAlerts(alerts) : []),
    [alerts, groupSimilar]
  );

  const mergedDuplicatesCount = groupSimilar
    ? Math.max(0, alerts.length - clusters.length)
    : 0;

  const totalItems = groupSimilar ? clusters.length : alerts.length;
  const displayedClusters = clusters.slice(0, visibleCount);
  const displayedAlerts = groupSimilar
    ? displayedClusters.map((c) => c.primary)
    : alerts.slice(0, visibleCount);
  const remaining = Math.max(0, totalItems - displayedAlerts.length);

  // Precompute stack & KEV matches once per displayed slice (eliminates regex work inside .map())
  const stackMatchesById = useMemo(() => {
    const map = new Map<number, string[]>();
    if (stackItems.length === 0) return map;
    for (const a of displayedAlerts) {
      const m = matchAlertToStack(a, stackItems);
      if (m.length > 0) map.set(a.id, m);
    }
    return map;
  }, [displayedAlerts, stackItems]);

  const kevHitById = useMemo(() => {
    const map = new Map<number, string>();
    if (!kevCveIds || kevCveIds.size === 0) return map;
    for (const a of displayedAlerts) {
      const hit = findKevHit(a, kevCveIds);
      if (hit) map.set(a.id, hit);
    }
    return map;
  }, [displayedAlerts, kevCveIds]);

  const toggleCluster = (clusterId: string) => {
    setExpandedClusters((prev) => {
      const next = new Set(prev);
      if (next.has(clusterId)) next.delete(clusterId);
      else next.add(clusterId);
      return next;
    });
  };

  return (
    <div className="soc-panel rounded-xl overflow-hidden">
      {/* Header with Correlation Toggle + Clean Table / Cards Toggle */}
      <div className="px-5 py-3.5 border-b border-[#d8e0ea] dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 flex-wrap">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
          <span className="rounded-md bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] px-2 py-0.5 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {totalItems}
          </span>
          {mergedDuplicatesCount > 0 && (
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              ({mergedDuplicatesCount} duplicate{mergedDuplicatesCount !== 1 ? "s" : ""} grouped)
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setGroupSimilar((g) => !g)}
            title="Group corroborating stories sharing the same CVE or headline across feeds"
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
              groupSimilar
                ? "border-blue-500/30 bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa]"
                : "border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
            }`}
          >
            <GitMerge className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Group Similar</span>
          </button>

          <div className="inline-flex items-center rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] p-0.5">
          <button
            type="button"
            onClick={() => setViewMode("table")}
            title="Table View"
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
              viewMode === "table"
                ? "bg-white dark:bg-[#0e1118] text-slate-900 dark:text-slate-100 shadow-sm"
                : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            <List className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Table</span>
          </button>
          <button
            type="button"
            onClick={() => setViewMode("grid")}
            title="Card Grid View"
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
              viewMode === "grid"
                ? "bg-white dark:bg-[#0e1118] text-slate-900 dark:text-slate-100 shadow-sm"
                : "text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            <LayoutGrid className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Cards</span>
          </button>
          </div>
        </div>
      </div>

      {/* TABLE VIEW */}
      {viewMode === "table" ? (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa]/80 dark:bg-white/[0.02] text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                <th className="py-3 pl-5 pr-4">Alert</th>
                <th className="py-3 px-4 whitespace-nowrap">Type</th>
                <th className="py-3 px-4 whitespace-nowrap">Severity</th>
                <th className="py-3 px-4 whitespace-nowrap">Source</th>
                <th className="py-3 px-4 whitespace-nowrap">Detected</th>
                <th className="py-3 pl-4 pr-5 text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e5eaf1] dark:divide-white/[0.06]">
              {displayedAlerts.map((alert, rowIdx) => {
                const isHigh = alert.severity === "High";
                const stackMatches = stackMatchesById.get(alert.id) ?? [];
                const kevHit = kevHitById.get(alert.id) ?? null;
                const triage = triageMap?.[alert.id];
                const showTriage = triage && triage.status !== "new";
                const cluster = groupSimilar ? displayedClusters[rowIdx] : null;
                const hasRelated = Boolean(cluster && cluster.related.length > 0);
                const isExpanded = Boolean(cluster && expandedClusters.has(cluster.id));

                return (
                  <Fragment key={alert.id}>
                    <tr
                      onClick={() => onSelect(alert)}
                      className="group cursor-pointer hover:bg-slate-900/[0.025] dark:hover:bg-white/[0.025] transition-colors"
                    >
                      <td
                        className={`py-4 pl-5 pr-4 max-w-[460px] ${
                          isHigh ? "border-l-2 border-l-rose-500" : "border-l-2 border-l-transparent"
                        }`}
                      >
                        <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100 group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa] transition-colors line-clamp-1">
                          {alert.title}
                        </p>
                        <div className="flex flex-wrap items-center gap-2 mt-1">
                          {hasRelated && cluster && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleCluster(cluster.id);
                              }}
                              title="Show corroborating sources reporting this same incident"
                              className="shrink-0 inline-flex items-center gap-1 rounded border border-[#d8e0ea] dark:border-white/[0.1] bg-[#f5f7fa] dark:bg-[#181d28] hover:border-[#2563eb]/40 px-1.5 py-0.5 text-[10px] font-mono font-medium text-slate-700 dark:text-slate-200 transition-colors"
                            >
                              <ChevronRight
                                className={`h-2.5 w-2.5 transition-transform ${
                                  isExpanded ? "rotate-90" : ""
                                }`}
                              />
                              <GitMerge className="h-2.5 w-2.5 text-[#2563eb] dark:text-[#60a5fa]" />
                              {cluster.sources.length} source{cluster.sources.length !== 1 ? "s" : ""} ·{" "}
                              {cluster.related.length + 1} reports
                            </button>
                          )}
                          {showTriage && (
                            <span
                              className={`shrink-0 inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-mono font-medium ${TRIAGE_META[triage.status].badgeClass}`}
                            >
                              <span className={`h-1.5 w-1.5 rounded-full ${TRIAGE_META[triage.status].dot}`} />
                              {TRIAGE_META[triage.status].label}
                            </span>
                          )}
                          {kevHit && (
                            <span
                              title={`Verified in CISA Known Exploited Vulnerabilities catalog (${kevHit})`}
                              className="shrink-0 inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-mono font-semibold text-rose-700 dark:text-rose-300"
                            >
                              <ShieldAlert className="h-2.5 w-2.5" />
                              KEV · {kevHit}
                            </span>
                          )}
                          {stackMatches.length > 0 && (
                            <span className="shrink-0 inline-flex items-center gap-1 rounded border border-blue-500/25 bg-blue-600/10 px-1.5 py-0.5 text-[10px] font-mono font-medium text-[#2563eb] dark:text-[#60a5fa]">
                              <Layers className="h-2.5 w-2.5" />
                              Affects Your Stack · {stackMatches.slice(0, 2).join(", ")}
                            </span>
                          )}
                          <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-1">
                            {alert.summary}
                          </p>
                        </div>
                      </td>
                      <td className="py-4 px-4 whitespace-nowrap">
                        <ThreatTypeBadge
                          type={alert.threat_type}
                          matchedKeyword={alert.matched_keyword}
                          reason={alert.classification_reason}
                        />
                      </td>
                      <td className="py-4 px-4 whitespace-nowrap">
                        <SeverityBadge severity={alert.severity} reason={alert.severity_reason} />
                      </td>
                      <td className="py-4 px-4 whitespace-nowrap">
                        <span className="text-xs text-slate-600 dark:text-slate-400">
                          {alert.source}
                        </span>
                      </td>
                      <td className="py-4 px-4 whitespace-nowrap">
                        <span
                          title={new Date(alert.published_at).toLocaleString()}
                          className="inline-flex items-center gap-1 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400"
                        >
                          <Clock className="h-3 w-3 opacity-60" />
                          {formatRelativeTime(alert.published_at, nowMs)}
                        </span>
                      </td>
                      <td
                        className="py-4 pl-4 pr-5 whitespace-nowrap text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onToggleBookmark(alert.id)}
                            title={alert.is_bookmarked ? "Remove bookmark" : "Bookmark alert"}
                            className={`active-pop p-1.5 rounded-lg transition-colors ${
                              alert.is_bookmarked
                                ? "text-amber-500 bg-amber-500/10 hover:bg-amber-500/20"
                                : "text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/70 dark:hover:bg-white/[0.06]"
                            }`}
                          >
                            <Bookmark
                              className="h-4 w-4"
                              fill={alert.is_bookmarked ? "currentColor" : "none"}
                            />
                          </button>
                          {alert.url && (
                            <a
                              href={alert.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              title="Open source advisory"
                              className="p-1.5 rounded-lg text-slate-400 hover:text-[#2563eb] dark:hover:text-[#60a5fa] hover:bg-slate-200/70 dark:hover:bg-white/[0.06] transition-colors"
                            >
                              <ExternalLink className="h-4 w-4" />
                            </a>
                          )}
                        </div>
                      </td>
                    </tr>

                    {/* Expanded Corroborating Source Reports */}
                    {isExpanded && cluster && (
                      <tr className="bg-[#f5f7fa]/70 dark:bg-[#0e1118]/70">
                        <td colSpan={6} className="px-8 py-3 space-y-2">
                          <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                            Related Reports in This Story ({cluster.related.length})
                          </p>
                          <div className="space-y-1.5">
                            {cluster.related.map((rel) => (
                              <button
                                key={rel.id}
                                type="button"
                                onClick={() => onSelect(rel)}
                                className="w-full text-left flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#d8e0ea] dark:border-white/[0.07] bg-white dark:bg-[#151a24] hover:border-[#2563eb]/40 px-3 py-2 text-xs transition-colors"
                              >
                                <span className="font-medium text-slate-800 dark:text-slate-200 truncate flex-1 min-w-[200px]">
                                  {rel.title}
                                </span>
                                <span className="flex items-center gap-2 shrink-0 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                                  <span>{rel.source}</span>
                                  <span>·</span>
                                  <span>{formatRelativeTime(rel.published_at, nowMs)}</span>
                                </span>
                              </button>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        /* CALM CARD GRID VIEW */
        <div className="p-5 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {displayedAlerts.map((alert) => {
            const isHigh = alert.severity === "High";
            const stackMatches = stackMatchesById.get(alert.id) ?? [];
            const kevHit = kevHitById.get(alert.id) ?? null;
            const triage = triageMap?.[alert.id];
            const showTriage = triage && triage.status !== "new";
            return (
              <article
                key={alert.id}
                onClick={() => onSelect(alert)}
                className={`group cursor-pointer rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#161a24] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 p-5 flex flex-col gap-3 transition-colors ${
                  isHigh ? "border-l-2 border-l-rose-500" : ""
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <SeverityBadge severity={alert.severity} reason={alert.severity_reason} />
                    <ThreatTypeBadge
                      type={alert.threat_type}
                      matchedKeyword={alert.matched_keyword}
                      reason={alert.classification_reason}
                    />
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onToggleBookmark(alert.id);
                    }}
                    className={`active-pop p-1.5 rounded-lg transition-colors ${
                      alert.is_bookmarked
                        ? "text-amber-500 bg-amber-500/10"
                        : "text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/[0.06]"
                    }`}
                  >
                    <Bookmark
                      className="h-3.5 w-3.5"
                      fill={alert.is_bookmarked ? "currentColor" : "none"}
                    />
                  </button>
                </div>

                <div className="flex-1 space-y-1.5">
                  {showTriage && (
                    <span
                      className={`inline-flex items-center gap-1 mr-1.5 rounded border px-1.5 py-0.5 text-[10px] font-mono font-medium ${TRIAGE_META[triage.status].badgeClass}`}
                    >
                      <span className={`h-1.5 w-1.5 rounded-full ${TRIAGE_META[triage.status].dot}`} />
                      {TRIAGE_META[triage.status].label}
                    </span>
                  )}
                  {kevHit && (
                    <span
                      title={`Verified in CISA Known Exploited Vulnerabilities catalog (${kevHit})`}
                      className="inline-flex items-center gap-1 mr-1.5 rounded border border-rose-500/35 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-mono font-semibold text-rose-700 dark:text-rose-300"
                    >
                      <ShieldAlert className="h-2.5 w-2.5" />
                      KEV · {kevHit}
                    </span>
                  )}
                  {stackMatches.length > 0 && (
                    <span className="inline-flex items-center gap-1 rounded border border-blue-500/25 bg-blue-600/10 px-1.5 py-0.5 text-[10px] font-mono font-medium text-[#2563eb] dark:text-[#60a5fa]">
                      <Layers className="h-2.5 w-2.5" />
                      Affects Your Stack · {stackMatches.slice(0, 2).join(", ")}
                    </span>
                  )}
                  <h4 className="text-[13px] font-medium leading-snug text-slate-900 dark:text-slate-100 group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa] transition-colors line-clamp-2">
                    {alert.title}
                  </h4>
                  <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                    {alert.summary}
                  </p>
                </div>

                <div className="pt-3 border-t border-[#e5eaf1] dark:border-white/[0.06] flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  <span className="truncate">{alert.source}</span>
                  <span
                    className="shrink-0"
                    title={new Date(alert.published_at).toLocaleString()}
                  >
                    {formatRelativeTime(alert.published_at, nowMs)}
                  </span>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Smooth Progressive Load More Footer */}
      {remaining > 0 && (
        <div className="px-5 py-3.5 border-t border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa]/80 dark:bg-white/[0.02] flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            Showing <strong className="text-slate-900 dark:text-slate-100">{displayedAlerts.length}</strong> of{" "}
            <strong className="text-slate-900 dark:text-slate-100">{totalItems}</strong> {groupSimilar ? "stories" : "alerts"}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setVisibleCount((c) => c + 50)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <ChevronDown className="h-3.5 w-3.5" />
              Show {Math.min(50, remaining)} more
            </button>
            <button
              type="button"
              onClick={() => setVisibleCount(totalItems)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              Show all ({totalItems})
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
