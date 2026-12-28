import { useMemo, useState } from "react";
import { Check, Copy, ExternalLink, Search } from "lucide-react";
import type { ThreatAlert } from "../types/threat";
import { extractIocs } from "../utils/iocExtractor";
import { SeverityBadge, ThreatTypeBadge } from "../components/Badges";

type IocKind = "all" | "cve" | "domain" | "ip" | "hash";

interface AggregatedIoc {
  value: string;
  kind: Exclude<IocKind, "all">;
  alerts: ThreatAlert[];
  highestSeverity: "High" | "Medium" | "Low";
}

interface IocExplorerPageProps {
  alerts: ThreatAlert[];
  onSelectAlert: (alert: ThreatAlert) => void;
  onCopied: (msg: string) => void;
}

const KIND_LABELS: Record<Exclude<IocKind, "all">, string> = {
  cve: "CVE",
  domain: "Domain",
  ip: "IPv4",
  hash: "Hash",
};

const SEV_RANK: Record<string, number> = { High: 3, Medium: 2, Low: 1 };

export function IocExplorerPage({ alerts, onSelectAlert, onCopied }: IocExplorerPageProps) {
  const [kindFilter, setKindFilter] = useState<IocKind>("all");
  const [search, setSearch] = useState("");
  const [selectedValue, setSelectedValue] = useState<string | null>(null);
  const [copiedValue, setCopiedValue] = useState<string | null>(null);

  const { allIocs, counts } = useMemo(() => {
    const map = new Map<string, AggregatedIoc>();
    const register = (value: string, kind: Exclude<IocKind, "all">, alert: ThreatAlert) => {
      const key = `${kind}:${value}`;
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          value,
          kind,
          alerts: [alert],
          highestSeverity:
            alert.severity === "High" || alert.severity === "Medium" || alert.severity === "Low"
              ? alert.severity
              : "Low",
        });
      } else {
        if (!existing.alerts.some((a) => a.id === alert.id)) existing.alerts.push(alert);
        if ((SEV_RANK[alert.severity] ?? 0) > (SEV_RANK[existing.highestSeverity] ?? 0)) {
          existing.highestSeverity = alert.severity as "High" | "Medium" | "Low";
        }
      }
    };

    alerts.forEach((alert) => {
      const extracted = extractIocs(`${alert.title} ${alert.summary}`);
      extracted.cves.forEach((v) => register(v, "cve", alert));
      extracted.domains.forEach((v) => register(v, "domain", alert));
      extracted.ips.forEach((v) => register(v, "ip", alert));
      extracted.hashes.forEach((v) => register(v, "hash", alert));
    });

    const list = Array.from(map.values()).sort((a, b) => {
      if (b.alerts.length !== a.alerts.length) return b.alerts.length - a.alerts.length;
      return (SEV_RANK[b.highestSeverity] ?? 0) - (SEV_RANK[a.highestSeverity] ?? 0);
    });

    return {
      allIocs: list,
      counts: {
        all: list.length,
        cve: list.filter((i) => i.kind === "cve").length,
        domain: list.filter((i) => i.kind === "domain").length,
        ip: list.filter((i) => i.kind === "ip").length,
        hash: list.filter((i) => i.kind === "hash").length,
      },
    };
  }, [alerts]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allIocs.filter((item) => {
      if (kindFilter !== "all" && item.kind !== kindFilter) return false;
      if (q && !item.value.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [allIocs, kindFilter, search]);

  const activeIoc = filtered.find((i) => i.value === selectedValue) ?? filtered[0] ?? null;

  const handleCopy = async (val: string, label: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedValue(val);
      onCopied(`Copied ${label}`);
      setTimeout(() => setCopiedValue(null), 1800);
    } catch {
      onCopied("Clipboard permission denied.");
    }
  };

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Consistent Page Title Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            IOC Explorer
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Extracted CVEs, domains, IPv4 addresses, and hashes across{" "}
            <span className="font-mono tabular-nums">{alerts.length}</span> live alerts.
          </p>
        </div>
        {filtered.length > 0 && (
          <button
            type="button"
            onClick={() =>
              handleCopy(
                filtered.map((i) => i.value).join("\n"),
                `${filtered.length} indicators`
              )
            }
            className="inline-flex items-center gap-1.5 self-start sm:self-auto rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
          >
            <Copy className="h-3.5 w-3.5" />
            Copy All ({filtered.length})
          </button>
        )}
      </div>

      {/* Filter & Search Bar */}
      <div className="soc-panel rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search CVE-2026-, domain, IP, or hash..."
            className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] pl-9 pr-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6]"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: "all", label: "All", count: counts.all },
              { id: "cve", label: "CVEs", count: counts.cve },
              { id: "domain", label: "Domains", count: counts.domain },
              { id: "ip", label: "IPv4", count: counts.ip },
              { id: "hash", label: "Hashes", count: counts.hash },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setKindFilter(tab.id)}
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                kindFilter === tab.id
                  ? "bg-blue-600/10 border-blue-500/30 text-[#2563eb] dark:text-[#60a5fa]"
                  : "border-[#d8e0ea] dark:border-white/[0.08] text-slate-600 dark:text-slate-400 hover:bg-slate-900/[0.03] dark:hover:bg-white/[0.04]"
              }`}
            >
              <span>{tab.label}</span>
              <span className="font-mono tabular-nums text-[10px] opacity-80">{tab.count}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Split Pane */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 soc-panel rounded-xl overflow-hidden flex flex-col max-h-[580px]">
          <div className="px-5 py-3 border-b border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-between text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
            <span>Indicators</span>
            <span className="tabular-nums">{filtered.length}</span>
          </div>
          <div className="flex-1 overflow-y-auto divide-y divide-[#e5eaf1] dark:divide-white/[0.06]">
            {filtered.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                No indicators matched your current filter.
              </div>
            ) : (
              filtered.map((item) => {
                const isSelected = activeIoc?.value === item.value;
                return (
                  <div
                    key={`${item.kind}:${item.value}`}
                    onClick={() => setSelectedValue(item.value)}
                    className={`group cursor-pointer px-5 py-3.5 flex items-center justify-between gap-2 transition-colors ${
                      isSelected
                        ? "bg-blue-600/[0.07] dark:bg-blue-500/[0.1] border-l-2 border-l-[#2563eb] dark:border-l-[#3b82f6]"
                        : "hover:bg-slate-900/[0.025] dark:hover:bg-white/[0.025] border-l-2 border-l-transparent"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="rounded border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] px-1.5 py-0.5 text-[9px] font-mono font-semibold uppercase text-slate-600 dark:text-slate-300">
                          {KIND_LABELS[item.kind]}
                        </span>
                        <span className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                          {item.kind === "hash" ? `${item.value.slice(0, 18)}…` : item.value}
                        </span>
                      </div>
                      <p className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-1">
                        {item.alerts.length} alert{item.alerts.length !== 1 ? "s" : ""} ·{" "}
                        {item.highestSeverity}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleCopy(item.value, item.value);
                      }}
                      title="Copy indicator"
                      className="p-1.5 rounded-lg text-slate-400 hover:text-[#2563eb] dark:hover:text-[#60a5fa] hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors shrink-0"
                    >
                      {copiedValue === item.value ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="lg:col-span-7 soc-panel rounded-xl overflow-hidden flex flex-col max-h-[580px]">
          <div className="px-5 py-3 border-b border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-between gap-2">
            <span className="text-xs font-mono font-medium text-slate-800 dark:text-slate-100 truncate">
              {activeIoc ? `Alerts Referencing ${activeIoc.value}` : "Select an indicator"}
            </span>
            {activeIoc && (
              <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                {activeIoc.alerts.length} match{activeIoc.alerts.length !== 1 ? "es" : ""}
              </span>
            )}
          </div>
          <div className="flex-1 overflow-y-auto p-5 space-y-3">
            {activeIoc ? (
              activeIoc.alerts.map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => onSelectAlert(alert)}
                  className="group w-full text-left rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#151a24] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 p-4 space-y-2 transition-colors"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <SeverityBadge severity={alert.severity} />
                      <ThreatTypeBadge type={alert.threat_type} />
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        {alert.source}
                      </span>
                    </div>
                    <ExternalLink className="h-3.5 w-3.5 text-slate-400 group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa] transition-colors" />
                  </div>
                  <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100 group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa] transition-colors leading-snug">
                    {alert.title}
                  </h4>
                  <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                    {alert.summary}
                  </p>
                </button>
              ))
            ) : (
              <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                Select any extracted indicator on the left to inspect its linked alerts.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
