import { LogIn, LogOut, Menu, Moon, RefreshCw, Sun, User } from "lucide-react";
import type { UserProfile } from "../types/threat";

interface HeaderProps {
  mode: string;
  isSyncing: boolean;
  autoSync: boolean;
  darkMode: boolean;
  lastSyncedAt: string | null;
  user: UserProfile | null;
  onSync: () => void;
  onToggleAutoSync: () => void;
  onToggleTheme: () => void;
  onOpenMobileMenu: () => void;
  onExportCsv: () => void;
  onOpenCommandPalette: () => void;
  onOpenAuth: () => void;
  onLogout: () => void;
  statusMessage?: string;
}

function formatSyncedTooltip(iso: string | null): string {
  if (!iso) return "Sync live public RSS feeds";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return "Sync live public RSS feeds";
  const diffSec = Math.floor((Date.now() - dt.getTime()) / 1000);
  if (diffSec < 45) return "Last synced just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `Last synced ${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `Last synced ${hrs}h ago`;
  return `Last synced ${dt.toLocaleDateString(undefined, { month: "short", day: "numeric" })}`;
}

export function Header({
  mode,
  isSyncing,
  autoSync,
  darkMode,
  lastSyncedAt,
  user,
  onSync,
  onToggleAutoSync,
  onToggleTheme,
  onOpenMobileMenu,
  onOpenAuth,
  onLogout,
  statusMessage,
}: HeaderProps) {
  const isLive = mode === "live";

  return (
    <header className="relative sticky top-0 z-20 h-14 sm:h-16 border-b border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#0e1118] px-3 sm:px-4 lg:px-6 flex items-center justify-between gap-2 sm:gap-4">
      {/* Subtle indeterminate sync progress bar */}
      {isSyncing && (
        <div className="pointer-events-none absolute inset-x-0 bottom-0 h-[2px] overflow-hidden bg-blue-500/15">
          <div className="h-full w-1/2 bg-gradient-to-r from-transparent via-blue-500 to-transparent animate-soc-progress" />
        </div>
      )}

      {/* Left: Mobile Menu + Sleek Title (full title on desktop & tablet, crisp short brand on phones) */}
      <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
        <button
          onClick={onOpenMobileMenu}
          className="lg:hidden p-1.5 -ml-1 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors shrink-0"
          aria-label="Open menu"
        >
          <Menu className="h-5 w-5" />
        </button>

        <div className="min-w-0 flex items-center sm:items-baseline gap-2 sm:gap-2.5">
          <h1 className="font-display text-[15px] sm:text-[17px] font-semibold tracking-tight text-slate-900 dark:text-slate-100 truncate">
            <span className="sm:hidden">ThreatWatch</span>
            <span className="hidden sm:inline">Cyber Threat News Dashboard</span>
          </h1>
          <span
            title={isLive ? "Connected to live feeds" : "Offline sample mode"}
            className={`sm:hidden h-2 w-2 rounded-full shrink-0 ${
              isLive ? "bg-emerald-500" : "bg-amber-500"
            }`}
          />
          <span className="hidden md:inline text-xs font-normal text-slate-500 dark:text-slate-400 whitespace-nowrap">
            by Naresh Kumar M
          </span>
        </div>
      </div>

      {/* Right: Single-Line Calm Controls */}
      <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
        {/* Compact Live / Sample Status Indicator (desktop/tablet) */}
        <span
          title={
            statusMessage ||
            (isLive
              ? "Connected to live public cybersecurity RSS feeds"
              : "Running in offline local sample mode")
          }
          className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#161a24] px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300"
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              isLive ? "bg-emerald-500" : "bg-amber-500"
            }`}
          />
          {isLive ? "Live" : "Sample"}
        </span>

        {/* Auto-Sync 5m Toggle (Desktop/Tablet Wallboard Mode) */}
        <button
          type="button"
          onClick={onToggleAutoSync}
          title={
            autoSync
              ? "Auto-sync ON — refreshes all 52 feeds every 5 minutes"
              : "Enable automatic 5-minute background feed sync"
          }
          className={`hidden md:inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-mono font-medium transition-colors shrink-0 ${
            autoSync
              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
              : "border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#161a24] text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-[#1e2432]"
          }`}
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              autoSync ? "bg-emerald-500 animate-pulse" : "bg-slate-400"
            }`}
          />
          Auto 5m
        </button>

        {/* Sync Feeds (Primary Steel Blue Accent) */}
        <button
          onClick={onSync}
          disabled={isSyncing}
          title={formatSyncedTooltip(lastSyncedAt)}
          aria-label="Sync feeds"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] disabled:opacity-60 disabled:cursor-not-allowed text-white px-2.5 sm:px-3 py-2 sm:py-1.5 text-xs font-medium transition-colors shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isSyncing ? "animate-spin" : ""}`} />
          <span className="hidden sm:inline">{isSyncing ? "Syncing..." : "Sync Feeds"}</span>
        </button>

        {/* Theme Toggle */}
        <button
          onClick={onToggleTheme}
          title={darkMode ? "Switch to Light Mode" : "Switch to Dark Mode"}
          aria-label="Toggle color theme"
          className="p-2 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#161a24] hover:bg-slate-100 dark:hover:bg-[#1e2432] text-slate-600 dark:text-slate-300 transition-colors"
        >
          {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        {/* Sign In / User Menu */}
        {user ? (
          <div className="inline-flex items-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#161a24] pl-2.5 pr-1 py-1">
            <User className="h-3.5 w-3.5 text-[#2563eb] dark:text-[#3b82f6] shrink-0" />
            <span className="hidden md:inline text-xs font-medium text-slate-800 dark:text-slate-200 max-w-[110px] truncate">
              {user.username}
            </span>
            <button
              type="button"
              onClick={onLogout}
              title={`Sign out (${user.username})`}
              aria-label="Sign out"
              className="p-1 rounded-md text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={onOpenAuth}
            aria-label="Sign in"
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#161a24] hover:bg-slate-100 dark:hover:bg-[#1e2432] p-2 sm:px-3 sm:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
          >
            <LogIn className="h-4 w-4 sm:h-3.5 sm:w-3.5" />
            <span className="hidden sm:inline">Sign In</span>
          </button>
        )}
      </div>
    </header>
  );
}
