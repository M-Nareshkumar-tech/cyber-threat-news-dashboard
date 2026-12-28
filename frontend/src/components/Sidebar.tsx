import {
  BarChart3,
  Bell,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Fingerprint,
  Info,
  LayoutDashboard,
  Radio,
  Shield,
  X,
} from "lucide-react";
import type { NavTab, UserProfile } from "../types/threat";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  bookmarkCount: number;
  highRiskCount: number;
  unreadAlertCount: number;
  totalSynced: number;
  user: UserProfile | null;
}

const NAV_ITEMS: Array<{
  id: NavTab;
  label: string;
  icon: typeof LayoutDashboard;
  badgeKey?: "bookmarks" | "highRisk" | "alerts";
}> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "feed", label: "Threat Feed", icon: Radio, badgeKey: "highRisk" },
  { id: "campaigns", label: "Campaigns", icon: Crosshair },
  { id: "alerts", label: "Alert Rules", icon: Bell, badgeKey: "alerts" },
  { id: "ioc-explorer", label: "IOC Explorer", icon: Fingerprint },
  { id: "bookmarks", label: "Bookmarks", icon: Bookmark, badgeKey: "bookmarks" },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
  { id: "about", label: "About", icon: Info },
];

export function Sidebar({
  activeTab,
  onSelectTab,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  bookmarkCount,
  highRiskCount,
  unreadAlertCount,
  totalSynced,
  user,
}: SidebarProps) {
  const handleSelect = (tab: NavTab) => {
    onSelectTab(tab);
    onCloseMobile();
  };

  const navContent = (
    <div className="flex h-full flex-col">
      {/* Brand Header */}
      <div className="flex items-center justify-between px-4 h-16 border-b border-[#d8e0ea] dark:border-white/[0.08]">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="h-8 w-8 shrink-0 rounded-lg bg-[#2563eb] dark:bg-[#3b82f6] flex items-center justify-center">
            <Shield className="h-4 w-4 text-white" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <p className="font-display text-[14px] font-semibold tracking-tight text-slate-900 dark:text-slate-100 truncate leading-tight">
                ThreatWatch
              </p>
              <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                SOC Console
              </p>
            </div>
          )}
        </div>
        <button
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-200/70 dark:hover:bg-white/[0.06] transition-colors"
          aria-label="Close navigation menu"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 px-3 py-4 space-y-1">
        {!collapsed && (
          <p className="px-3 pb-2 text-[10px] font-mono uppercase tracking-[0.14em] text-slate-400 dark:text-slate-500">
            Navigation
          </p>
        )}
        {NAV_ITEMS.map(({ id, label, icon: Icon, badgeKey }) => {
          const isActive = activeTab === id;
          const badgeVal =
            badgeKey === "bookmarks"
              ? bookmarkCount
              : badgeKey === "highRisk"
                ? highRiskCount
                : badgeKey === "alerts"
                  ? unreadAlertCount
                  : 0;

          return (
            <button
              key={id}
              onClick={() => handleSelect(id)}
              title={collapsed ? label : undefined}
              className={`group relative w-full flex items-center gap-3 rounded-lg px-3 py-2 text-[13px] font-medium transition-colors ${
                isActive
                  ? "bg-blue-600/[0.08] dark:bg-blue-500/[0.12] text-[#2563eb] dark:text-[#60a5fa]"
                  : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-900/[0.04] dark:hover:bg-white/[0.04]"
              } ${collapsed ? "justify-center px-2" : ""}`}
            >
              {/* Subtle left active bar (no neon glow) */}
              {isActive && (
                <span className="absolute left-0 top-1/2 -translate-y-1/2 h-4 w-[2px] rounded-r bg-[#2563eb] dark:bg-[#3b82f6]" />
              )}

              <Icon
                className={`h-4 w-4 shrink-0 ${
                  isActive
                    ? "text-[#2563eb] dark:text-[#60a5fa]"
                    : "text-slate-400 dark:text-slate-500 group-hover:text-slate-600 dark:group-hover:text-slate-300"
                }`}
              />
              {!collapsed && <span className="flex-1 text-left truncate">{label}</span>}
              {!collapsed && badgeVal > 0 && (
                <span
                  className={`rounded-md px-1.5 py-0.5 text-[10px] font-mono font-semibold tabular-nums leading-none ${
                    badgeKey === "highRisk"
                      ? "bg-rose-500/10 text-rose-600 dark:text-rose-400"
                      : "bg-slate-200/80 dark:bg-white/[0.07] text-slate-600 dark:text-slate-300"
                  }`}
                >
                  {badgeVal}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Compact Footer: User Status + Synced Count */}
      <div className="p-3 border-t border-[#d8e0ea] dark:border-white/[0.08] space-y-2">
        {!collapsed ? (
          <div className="flex items-center justify-between gap-2 rounded-lg bg-white dark:bg-[#141822] border border-[#d8e0ea] dark:border-white/[0.07] px-3 py-2.5">
            <div className="min-w-0">
              <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                {user ? user.username : "Guest"}
              </p>
              <p className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                {user ? user.role.toUpperCase() : "Read-only"}
              </p>
            </div>
            <div className="text-right shrink-0">
              <p className="text-xs font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                {totalSynced}
              </p>
              <p className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                synced
              </p>
            </div>
          </div>
        ) : (
          <div
            title={`${user ? user.username : "Guest"} · ${totalSynced} synced`}
            className="text-center py-1.5 rounded-lg bg-white dark:bg-[#141822] border border-[#d8e0ea] dark:border-white/[0.07]"
          >
            <span className="text-[10px] font-mono font-semibold tabular-nums text-slate-700 dark:text-slate-300">
              {totalSynced}
            </span>
          </div>
        )}

        <button
          onClick={onToggleCollapse}
          className="hidden lg:flex w-full items-center justify-center gap-2 rounded-lg py-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:bg-slate-900/[0.04] dark:hover:bg-white/[0.04] hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          {!collapsed && <span>Collapse</span>}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-950/50 backdrop-blur-sm lg:hidden animate-fade-in"
          onClick={onCloseMobile}
        />
      )}

      {/* Mobile Drawer */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-[#f5f7fa] dark:bg-[#0e1118] border-r border-[#d8e0ea] dark:border-white/[0.08] transform transition-transform duration-200 ease-out lg:hidden ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {navContent}
      </aside>

      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:flex lg:flex-col lg:fixed lg:inset-y-0 lg:left-0 bg-[#f5f7fa] dark:bg-[#0e1118] border-r border-[#d8e0ea] dark:border-white/[0.08] transition-[width] duration-200 ease-out z-30 ${
          collapsed ? "w-[72px]" : "w-60"
        }`}
      >
        {navContent}
      </aside>
    </>
  );
}
