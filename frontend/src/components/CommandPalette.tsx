import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  BarChart3,
  Bookmark,
  Download,
  Fingerprint,
  Info,
  LayoutDashboard,
  Moon,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  Sun,
} from "lucide-react";
import type { NavTab, ThreatAlert } from "../types/threat";
import { SeverityBadge } from "./Badges";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  alerts: ThreatAlert[];
  darkMode: boolean;
  onNavigate: (tab: NavTab) => void;
  onSelectAlert: (alert: ThreatAlert) => void;
  onSync: () => void;
  onExportCsv: () => void;
  onToggleTheme: () => void;
}

interface ActionItem {
  id: string;
  label: string;
  hint?: string;
  icon: typeof LayoutDashboard;
  run: () => void;
}

export function CommandPalette({
  open,
  onClose,
  alerts,
  darkMode,
  onNavigate,
  onSelectAlert,
  onSync,
  onExportCsv,
  onToggleTheme,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setTimeout(() => inputRef.current?.focus(), 30);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const actions: ActionItem[] = useMemo(
    () => [
      { id: "nav-overview", label: "Go to Overview", hint: "Dashboard", icon: LayoutDashboard, run: () => onNavigate("overview") },
      { id: "nav-feed", label: "Go to Threat Feed", hint: "All Alerts", icon: Radio, run: () => onNavigate("feed") },
      { id: "nav-ioc", label: "Go to IOC Explorer", hint: "Indicators", icon: Fingerprint, run: () => onNavigate("ioc-explorer") },
      { id: "nav-bookmarks", label: "Go to Bookmarks", hint: "Watchlist", icon: Bookmark, run: () => onNavigate("bookmarks") },
      { id: "nav-analytics", label: "Go to Analytics", hint: "Charts", icon: BarChart3, run: () => onNavigate("analytics") },
      { id: "nav-about", label: "Go to About", hint: "Architecture", icon: Info, run: () => onNavigate("about") },
      { id: "act-sync", label: "Sync Public RSS Feeds", hint: "Action", icon: RefreshCw, run: onSync },
      { id: "act-export", label: "Export CSV Threat Brief", hint: "Download", icon: Download, run: onExportCsv },
      {
        id: "act-theme",
        label: darkMode ? "Switch to Light Mode" : "Switch to Dark Mode",
        hint: "Appearance",
        icon: darkMode ? Sun : Moon,
        run: onToggleTheme,
      },
    ],
    [darkMode, onExportCsv, onNavigate, onSync, onToggleTheme]
  );

  const q = query.trim().toLowerCase();

  const filteredActions = useMemo(
    () =>
      q
        ? actions.filter(
            (a) =>
              a.label.toLowerCase().includes(q) ||
              (a.hint && a.hint.toLowerCase().includes(q))
          )
        : actions,
    [actions, q]
  );

  const matchedAlerts = useMemo(() => {
    const pool = q
      ? alerts.filter(
          (a) =>
            a.title.toLowerCase().includes(q) ||
            a.threat_type.toLowerCase().includes(q) ||
            a.source.toLowerCase().includes(q) ||
            a.matched_keyword.toLowerCase().includes(q)
        )
      : alerts.filter((a) => a.severity === "High");
    return pool.slice(0, 5);
  }, [alerts, q]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4">
      <div
        className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm animate-fade-in"
        onClick={onClose}
      />

      <div className="relative z-10 w-full max-w-xl rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] shadow-modal overflow-hidden animate-toast-in">
        <div className="h-14 flex items-center gap-3 px-4 border-b border-[#d8e0ea] dark:border-white/[0.08]">
          <Search className="h-4 w-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to page, run an action, or search alerts..."
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
          />
          <kbd className="rounded border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] px-1.5 py-0.5 text-[10px] font-mono text-slate-500 dark:text-slate-400">
            ESC
          </kbd>
        </div>

        <div className="max-h-[380px] overflow-y-auto p-2 space-y-3">
          {filteredActions.length > 0 && (
            <div>
              <p className="px-3 py-1 text-[10px] font-mono uppercase tracking-[0.12em] text-slate-400 dark:text-slate-500">
                Quick Actions
              </p>
              <div className="space-y-0.5">
                {filteredActions.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        item.run();
                        onClose();
                      }}
                      className="w-full flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-blue-600/[0.08] dark:hover:bg-blue-500/[0.12] hover:text-[#2563eb] dark:hover:text-[#60a5fa] transition-colors"
                    >
                      <span className="flex items-center gap-2.5">
                        <Icon className="h-4 w-4 opacity-70" />
                        {item.label}
                      </span>
                      <span className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400 dark:text-slate-500">
                        {item.hint}
                        <ArrowRight className="h-3 w-3 opacity-60" />
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {matchedAlerts.length > 0 && (
            <div>
              <p className="px-3 py-1 text-[10px] font-mono uppercase tracking-[0.12em] text-slate-400 dark:text-slate-500">
                {q ? "Matching Alerts" : "Priority High-Risk Alerts"}
              </p>
              <div className="space-y-0.5">
                {matchedAlerts.map((alert) => (
                  <button
                    key={alert.id}
                    type="button"
                    onClick={() => {
                      onSelectAlert(alert);
                      onClose();
                    }}
                    className="w-full flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-left hover:bg-slate-900/[0.04] dark:hover:bg-white/[0.04] transition-colors"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <ShieldAlert className="h-4 w-4 text-rose-500 shrink-0" />
                      <span className="min-w-0">
                        <span className="block text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                          {alert.title}
                        </span>
                        <span className="block text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate">
                          {alert.source} · {alert.threat_type}
                        </span>
                      </span>
                    </span>
                    <span className="shrink-0">
                      <SeverityBadge severity={alert.severity} />
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {filteredActions.length === 0 && matchedAlerts.length === 0 && (
            <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No commands or alerts matched &ldquo;{query}&rdquo;.
            </div>
          )}
        </div>

        <div className="px-4 py-2.5 border-t border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#0e1118] flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400">
          <span>Command Palette</span>
          <span>Ctrl+K to toggle · Esc to close</span>
        </div>
      </div>
    </div>
  );
}
