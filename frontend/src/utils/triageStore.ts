/**
 * Client-side Analyst Triage Status & Investigation Notes store.
 * Persists safely in localStorage so triage state survives refreshes with zero DB latency.
 */

export type TriageStatus = "new" | "investigating" | "resolved" | "dismissed";

export interface AlertTriageRecord {
  status: TriageStatus;
  note: string;
  updatedAt: string;
}

export type TriageMap = Record<number, AlertTriageRecord>;

const STORAGE_KEY = "threatwatch_triage_v1";

export function loadTriageMap(): TriageMap {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object") return {};
    return parsed as TriageMap;
  } catch {
    return {};
  }
}

export function saveTriageMap(map: TriageMap): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore quota or private-browsing errors
  }
}

export function getAlertTriage(map: TriageMap, alertId: number): AlertTriageRecord {
  return (
    map[alertId] ?? {
      status: "new",
      note: "",
      updatedAt: "",
    }
  );
}

export const TRIAGE_META: Record<
  TriageStatus,
  { label: string; dot: string; badgeClass: string; activeClass: string }
> = {
  new: {
    label: "New",
    dot: "bg-slate-400",
    badgeClass: "",
    activeClass:
      "bg-slate-200/80 dark:bg-white/[0.12] text-slate-900 dark:text-slate-100 border-slate-300 dark:border-white/[0.18]",
  },
  investigating: {
    label: "Investigating",
    dot: "bg-amber-500",
    badgeClass:
      "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    activeClass:
      "bg-amber-500/15 text-amber-800 dark:text-amber-200 border-amber-500/40",
  },
  resolved: {
    label: "Resolved",
    dot: "bg-emerald-500",
    badgeClass:
      "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    activeClass:
      "bg-emerald-500/15 text-emerald-800 dark:text-emerald-200 border-emerald-500/40",
  },
  dismissed: {
    label: "Dismissed",
    dot: "bg-slate-400",
    badgeClass:
      "border-slate-300/70 dark:border-white/[0.10] bg-slate-100 dark:bg-white/[0.04] text-slate-500 dark:text-slate-400",
    activeClass:
      "bg-slate-500/15 text-slate-700 dark:text-slate-200 border-slate-400/40",
  },
};
