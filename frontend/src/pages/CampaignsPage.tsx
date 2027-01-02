import { useMemo, useState } from "react";
import { ArrowRight, Crosshair, Search, Sparkles, X } from "lucide-react";
import type { ThreatAlert } from "../types/threat";
import {
  extractCampaigns,
  type ActorCategory,
  type CampaignDossier,
} from "../utils/campaignExtractor";
import { SeverityBadge } from "../components/Badges";

interface CampaignsPageProps {
  alerts: ThreatAlert[];
  onSelectAlert: (alert: ThreatAlert) => void;
  onFilterFeed: (query: string) => void;
  onAskAi?: (alert: ThreatAlert) => void;
}

const CATEGORIES: Array<"All" | ActorCategory> = [
  "All",
  "Ransomware Group",
  "Nation-State APT",
  "Cybercrime / Extortion",
  "Malware / Stealer",
];

function StatusPill({ status }: { status: CampaignDossier["activityStatus"] }) {
  const cls =
    status === "Active Today"
      ? "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/25"
      : status === "Recent 7d"
        ? "bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25"
        : "bg-slate-100 dark:bg-white/[0.05] text-slate-600 dark:text-slate-400 border-[#d8e0ea] dark:border-white/[0.08]";
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-mono font-medium ${cls}`}>
      {status === "Active Today" && <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />}
      {status}
    </span>
  );
}

export function CampaignsPage({
  alerts,
  onSelectAlert,
  onFilterFeed,
  onAskAi,
}: CampaignsPageProps) {
  const [category, setCategory] = useState<"All" | ActorCategory>("All");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const allCampaigns = useMemo(() => extractCampaigns(alerts), [alerts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allCampaigns.filter((c) => {
      if (category !== "All" && c.actor.category !== category) return false;
      if (!q) return true;
      return (
        c.actor.name.toLowerCase().includes(q) ||
        c.actor.category.toLowerCase().includes(q) ||
        (c.actor.aliases ?? []).some((a) => a.toLowerCase().includes(q)) ||
        c.cves.some((cve) => cve.toLowerCase().includes(q))
      );
    });
  }, [allCampaigns, category, query]);

  const selected = useMemo(
    () => allCampaigns.find((c) => c.actor.id === selectedId) ?? null,
    [allCampaigns, selectedId]
  );

  const activeTodayCount = allCampaigns.filter((c) => c.activityStatus === "Active Today").length;
  const totalLinkedAlerts = allCampaigns.reduce((acc, c) => acc + c.totalAlerts, 0);

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <p className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#2563eb] dark:text-[#60a5fa] font-semibold">
            Threat Attribution
          </p>
          <h2 className="font-display text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 mt-0.5">
            Threat Actors &amp; Campaigns
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Automatically correlated actor dossiers extracted from your {alerts.length} live intelligence reports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] px-2.5 py-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
            {allCampaigns.length} tracked actors
          </span>
          <span className="rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-1 text-[11px] font-mono tabular-nums text-rose-600 dark:text-rose-400">
            {activeTodayCount} active today
          </span>
          <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] px-2.5 py-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
            {totalLinkedAlerts} linked alerts
          </span>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="soc-panel rounded-xl p-3.5 flex flex-col md:flex-row md:items-center gap-3">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search actor, alias, malware family, or CVE..."
            className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] pl-9 pr-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              onClick={() => setCategory(cat)}
              className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
                category === cat
                  ? "border-[#2563eb] bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa]"
                  : "border-[#d8e0ea] dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.04]"
              }`}
            >
              {cat === "Cybercrime / Extortion" ? "Cybercrime" : cat}
            </button>
          ))}
        </div>
      </div>

      {/* Selected Dossier Inspector */}
      {selected && (
        <div className="soc-panel rounded-xl overflow-hidden border-[#2563eb]/40 dark:border-[#3b82f6]/40 animate-fade-in">
          <div className="p-5 border-b border-[#d8e0ea] dark:border-white/[0.08] bg-slate-50/70 dark:bg-[#0e1118]/70 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div className="space-y-2 max-w-2xl">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {selected.actor.name}
                </h3>
                <StatusPill status={selected.activityStatus} />
                <span className="rounded border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] px-2 py-0.5 text-[10px] font-mono text-slate-600 dark:text-slate-300">
                  {selected.actor.category}
                  {selected.actor.origin ? ` · ${selected.actor.origin}` : ""}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {selected.actor.description}
              </p>
              <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                <span>Confidence: <strong className="text-[#2563eb] dark:text-[#60a5fa]">{selected.confidenceScore}%</strong></span>
                <span>Sources: <strong className="text-slate-800 dark:text-slate-200">{selected.sources.length}</strong></span>
                <span className="text-rose-600 dark:text-rose-400">High: {selected.highCount}</span>
                <span className="text-amber-600 dark:text-amber-400">Med: {selected.mediumCount}</span>
                <span className="text-emerald-600 dark:text-emerald-400">Low: {selected.lowCount}</span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {onAskAi && selected.alerts[0] && (
                <button
                  onClick={() => onAskAi(selected.alerts[0])}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] px-3 py-1.5 text-xs font-medium text-white transition-colors"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  Analyze with AI
                </button>
              )}
              <button
                onClick={() => onFilterFeed(selected.actor.name.split(" / ")[0])}
                className="inline-flex items-center gap-1 rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-white dark:bg-[#12161f] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
              >
                Open in Feed
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={() => setSelectedId(null)}
                aria-label="Close dossier"
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-200/70 dark:hover:bg-white/[0.06]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {selected.alerts.slice(0, 6).map((alert) => (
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
        </div>
      )}

      {/* Actor Cards Grid */}
      {filtered.length === 0 ? (
        <div className="soc-panel rounded-xl p-10 text-center">
          <Crosshair className="h-7 w-7 mx-auto text-slate-400 mb-3" />
          <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
            No matching threat actor campaigns found
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Try clearing your search or syncing the latest live RSS feeds.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {filtered.map((c) => {
            const isSelected = c.actor.id === selectedId;
            return (
              <button
                key={c.actor.id}
                type="button"
                onClick={() => setSelectedId(isSelected ? null : c.actor.id)}
                className={`soc-panel rounded-xl p-4 text-left flex flex-col justify-between gap-3 transition-all hover:border-[#2563eb]/50 dark:hover:border-[#3b82f6]/50 ${
                  isSelected ? "ring-2 ring-[#2563eb] dark:ring-[#3b82f6]" : ""
                }`}
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {c.actor.name}
                      </h3>
                      <p className="text-[10px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                        {c.actor.category}
                        {c.actor.origin ? ` · ${c.actor.origin}` : ""}
                      </p>
                    </div>
                    <StatusPill status={c.activityStatus} />
                  </div>

                  <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                    {c.actor.description}
                  </p>
                </div>

                <div className="space-y-2 pt-2 border-t border-[#d8e0ea]/70 dark:border-white/[0.06]">
                  <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    <span>
                      {c.totalAlerts} {c.totalAlerts === 1 ? "report" : "reports"} ·{" "}
                      {c.sources.length} {c.sources.length === 1 ? "source" : "sources"}
                    </span>
                    <span className="text-[#2563eb] dark:text-[#60a5fa] font-semibold">
                      {c.confidenceScore}% conf
                    </span>
                  </div>

                  {/* Subtle Confidence Bar */}
                  <div className="h-1 w-full rounded-full bg-slate-200/80 dark:bg-white/[0.06] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[#2563eb] dark:bg-[#3b82f6]"
                      style={{ width: `${c.confidenceScore}%` }}
                    />
                  </div>

                  {c.cves.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {c.cves.slice(0, 3).map((cve) => (
                        <span
                          key={cve}
                          className="rounded bg-slate-100 dark:bg-white/[0.05] px-1.5 py-0.5 text-[10px] font-mono text-slate-600 dark:text-slate-300"
                        >
                          {cve}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
