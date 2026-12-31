import type { RefObject } from "react";
import { Layers, RotateCcw, Search, ShieldAlert, X } from "lucide-react";
import type { ThreatFilters } from "../types/threat";

const THREAT_TYPES = [
  "All",
  "Ransomware",
  "Zero-Day",
  "Spyware",
  "Phishing",
  "Malware",
  "CVE",
  "Data Breach",
  "Informational",
];

const PRESETS: Array<{ label: string; threat_type: string; severity: string }> = [
  { label: "Active Zero-Days", threat_type: "Zero-Day", severity: "High" },
  { label: "Critical CVEs", threat_type: "CVE", severity: "High" },
  { label: "Ransomware Watch", threat_type: "Ransomware", severity: "All" },
  { label: "Live Breaches", threat_type: "Data Breach", severity: "All" },
  { label: "Spyware Intel", threat_type: "Spyware", severity: "All" },
];

interface SeverityCounts {
  all: number;
  high: number;
  medium: number;
  low: number;
}

interface FilterBarProps {
  filters: ThreatFilters;
  sources: string[];
  severityCounts: SeverityCounts;
  myStackOnly: boolean;
  stackMatchCount: number;
  stackConfigured: boolean;
  onToggleMyStack: () => void;
  onOpenStackModal: () => void;
  kevOnly: boolean;
  kevMatchCount: number;
  onToggleKevOnly: () => void;
  searchInputRef?: RefObject<HTMLInputElement>;
  onChange: (next: ThreatFilters) => void;
  onReset: () => void;
  resultCount: number;
}

export function FilterBar({
  filters,
  sources,
  severityCounts,
  myStackOnly,
  stackMatchCount,
  stackConfigured,
  onToggleMyStack,
  onOpenStackModal,
  kevOnly,
  kevMatchCount,
  onToggleKevOnly,
  searchInputRef,
  onChange,
  onReset,
  resultCount,
}: FilterBarProps) {
  const hasActiveFilters =
    filters.q.trim() !== "" ||
    filters.severity !== "All" ||
    filters.threat_type !== "All" ||
    filters.source !== "All" ||
    myStackOnly ||
    kevOnly;

  const activePreset = PRESETS.find(
    (p) => p.threat_type === filters.threat_type && p.severity === filters.severity
  );

  const selectClass =
    "w-full sm:w-auto min-w-0 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6] transition-colors";

  const quickSeverities: Array<{
    key: "All" | "High" | "Medium" | "Low";
    label: string;
    count: number;
    dotClass: string;
    activeClass: string;
  }> = [
    {
      key: "All",
      label: "All",
      count: severityCounts.all,
      dotClass: "bg-slate-400",
      activeClass:
        "bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa] border-blue-500/30",
    },
    {
      key: "High",
      label: "High",
      count: severityCounts.high,
      dotClass: "bg-rose-500",
      activeClass:
        "bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30",
    },
    {
      key: "Medium",
      label: "Medium",
      count: severityCounts.medium,
      dotClass: "bg-amber-500",
      activeClass:
        "bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/30",
    },
    {
      key: "Low",
      label: "Low",
      count: severityCounts.low,
      dotClass: "bg-emerald-500",
      activeClass:
        "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    },
  ];

  return (
    <div className="soc-panel rounded-xl p-4 space-y-3">
      {/* Row 1: Search + Type, Source, Sort */}
      <div className="flex flex-col lg:flex-row lg:items-center gap-2.5">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            ref={searchInputRef}
            type="text"
            value={filters.q}
            onChange={(e) => onChange({ ...filters, q: e.target.value })}
            placeholder="Search CVEs, threats, keywords, or sources..."
            className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] pl-9 pr-12 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6] transition-colors"
          />
          {filters.q ? (
            <button
              type="button"
              onClick={() => onChange({ ...filters, q: "" })}
              aria-label="Clear search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          ) : (
            <kbd
              title="Press / to focus search"
              className="hidden sm:inline-flex absolute right-2.5 top-1/2 -translate-y-1/2 items-center rounded border border-[#d8e0ea] dark:border-white/[0.1] bg-[#f5f7fa] dark:bg-white/[0.04] px-1.5 py-0.5 text-[10px] font-mono text-slate-500 dark:text-slate-400"
            >
              /
            </kbd>
          )}
        </div>

        <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2">
          <select
            aria-label="Filter by threat type"
            value={filters.threat_type}
            onChange={(e) => onChange({ ...filters, threat_type: e.target.value })}
            className={selectClass}
          >
            {THREAT_TYPES.map((type) => (
              <option key={type} value={type}>
                {type === "All" ? "Type: All" : type}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by source"
            value={filters.source}
            onChange={(e) => onChange({ ...filters, source: e.target.value })}
            className={selectClass}
          >
            <option value="All">Source: All</option>
            {sources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>

          <select
            aria-label="Sort alerts"
            value={filters.sort}
            onChange={(e) =>
              onChange({
                ...filters,
                sort: e.target.value as ThreatFilters["sort"],
              })
            }
            className={selectClass}
          >
            <option value="newest">Sort: Newest</option>
            <option value="severity">Sort: Highest Risk</option>
            <option value="oldest">Sort: Oldest</option>
          </select>

          {/* Compact Presets Dropdown */}
          <select
            aria-label="Quick presets"
            value={activePreset?.label ?? ""}
            onChange={(e) => {
              const found = PRESETS.find((p) => p.label === e.target.value);
              if (found) {
                onChange({
                  ...filters,
                  threat_type: found.threat_type,
                  severity: found.severity,
                });
              } else {
                onChange({ ...filters, threat_type: "All", severity: "All" });
              }
            }}
            className={selectClass}
          >
            <option value="">Presets…</option>
            {PRESETS.map((p) => (
              <option key={p.label} value={p.label}>
                {p.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Row 2: Calm Severity Pills + Dynamic Count + Clear */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 pt-2.5 border-t border-[#d8e0ea]/70 dark:border-white/[0.06]">
        <div className="flex flex-wrap items-center gap-1.5">
          {quickSeverities.map((sev) => {
            const isActive = filters.severity === sev.key;
            return (
              <button
                key={sev.key}
                type="button"
                onClick={() => onChange({ ...filters, severity: sev.key })}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                  isActive
                    ? sev.activeClass
                    : "border-[#d8e0ea] dark:border-white/[0.08] bg-transparent text-slate-600 dark:text-slate-400 hover:bg-slate-900/[0.03] dark:hover:bg-white/[0.04]"
                }`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${sev.dotClass}`} />
                <span>{sev.label}</span>
                <span className="font-mono tabular-nums text-[10px] opacity-80">
                  {sev.count}
                </span>
              </button>
            );
          })}

          <span className="mx-1 h-4 w-px bg-[#d8e0ea] dark:bg-white/[0.1]" />

          {/* Calm My Stack Filter Pill */}
          <button
            type="button"
            onClick={() => (stackConfigured ? onToggleMyStack() : onOpenStackModal())}
            title={
              stackConfigured
                ? "Show only alerts affecting your configured stack"
                : "Configure your tech stack to match relevant alerts"
            }
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
              myStackOnly
                ? "bg-[#2563eb] dark:bg-[#3b82f6] text-white border-[#2563eb] dark:border-[#3b82f6]"
                : "border-[#d8e0ea] dark:border-white/[0.08] bg-transparent text-slate-600 dark:text-slate-400 hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 hover:text-[#2563eb] dark:hover:text-[#60a5fa]"
            }`}
          >
            <Layers className="h-3 w-3" />
            <span>My Stack</span>
            {stackConfigured && (
              <span className="font-mono tabular-nums text-[10px] opacity-85">
                {stackMatchCount}
              </span>
            )}
          </button>

          {/* One-Click CISA KEV Verified Filter Pill */}
          {kevMatchCount > 0 && (
            <button
              type="button"
              onClick={onToggleKevOnly}
              title="Show only alerts referencing verified CISA Known Exploited Vulnerabilities"
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                kevOnly
                  ? "bg-rose-600 text-white border-rose-600"
                  : "border-rose-500/30 bg-rose-500/[0.06] text-rose-700 dark:text-rose-300 hover:bg-rose-500/15"
              }`}
            >
              <ShieldAlert className="h-3 w-3" />
              <span>CISA KEV</span>
              <span className="font-mono tabular-nums text-[10px] opacity-90">
                {kevMatchCount}
              </span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span className="font-mono tabular-nums text-[11px]">
            {resultCount} alert{resultCount !== 1 ? "s" : ""}
          </span>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:text-[#2563eb] dark:hover:text-[#60a5fa] transition-colors"
            >
              <RotateCcw className="h-3 w-3" />
              Clear
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
