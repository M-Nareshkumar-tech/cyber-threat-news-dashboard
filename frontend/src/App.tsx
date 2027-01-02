import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertCircle, ArrowRight, Bookmark, CheckCircle2, Info, Radio, Sparkles } from "lucide-react";
import {
  api,
  ApiError,
  getStoredToken,
  setStoredToken,
  setUnauthorizedHandler,
} from "./services/api";
import type {
  AnalyticsResponse,
  AuthResponse,
  NavTab,
  ThreatAlert,
  ThreatFilters,
  UserProfile,
} from "./types/threat";
import { Sidebar } from "./components/Sidebar";
import { Header } from "./components/Header";
import { KpiCards } from "./components/KpiCards";
import { ThreatTrendAreaChart, ThreatTypeDonutChart } from "./components/Charts";
import { FilterBar } from "./components/FilterBar";
import { ThreatTable } from "./components/ThreatTable";
import { ThreatDrawer } from "./components/ThreatDrawer";
import { ThreatTicker } from "./components/ThreatTicker";
import { CommandPalette } from "./components/CommandPalette";
import { AuthModal } from "./components/AuthModal";
import { OverviewHero } from "./components/OverviewHero";
import { ThreatBriefModal } from "./components/ThreatBriefModal";
import { AiAssistantDrawer } from "./components/AiAssistantDrawer";
import { MyStackModal } from "./components/MyStackModal";
import {
  loadGuestStack,
  matchAlertToStack,
  saveGuestStack,
} from "./utils/stackMatcher";
import {
  getAlertTriage,
  loadTriageMap,
  saveTriageMap,
  type TriageMap,
  type TriageStatus,
} from "./utils/triageStore";
import { ChartSkeleton, KpiSkeleton, TableSkeleton } from "./components/Skeletons";
import { EmptyState } from "./components/EmptyState";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import { AboutPage } from "./pages/AboutPage";
import { IocExplorerPage } from "./pages/IocExplorerPage";
import { AlertRulesPage } from "./pages/AlertRulesPage";
import { CampaignsPage } from "./pages/CampaignsPage";

const SWR_CACHE_KEY = "threatwatch_swr_v1";

interface SwrCache {
  analytics: AnalyticsResponse | null;
  sources: string[];
  alerts: ThreatAlert[];
  lastSyncedAt: string | null;
  statusMessage: string;
}

function readSwrCache(): SwrCache | null {
  try {
    const raw = localStorage.getItem(SWR_CACHE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as SwrCache;
  } catch {
    return null;
  }
}

function writeSwrCache(data: SwrCache): void {
  try {
    localStorage.setItem(
      SWR_CACHE_KEY,
      JSON.stringify({
        ...data,
        // Cap cached alerts at 200 to keep localStorage fast and compact (~150 KB)
        alerts: data.alerts.slice(0, 200),
      })
    );
  } catch {
    // Ignore storage quota errors
  }
}

const INITIAL_FILTERS: ThreatFilters = {
  q: "",
  severity: "All",
  threat_type: "All",
  source: "All",
  sort: "newest",
};

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(true);

  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(
    () => readSwrCache()?.analytics ?? null
  );
  const [allAlerts, setAllAlerts] = useState<ThreatAlert[]>(
    () => readSwrCache()?.alerts ?? []
  );
  const [threats, setThreats] = useState<ThreatAlert[]>(
    () => readSwrCache()?.alerts ?? []
  );
  const [sources, setSources] = useState<string[]>(
    () => readSwrCache()?.sources ?? []
  );
  const [filters, setFilters] = useState<ThreatFilters>(INITIAL_FILTERS);
  const [debouncedQuery, setDebouncedQuery] = useState("");

  const [selectedAlert, setSelectedAlert] = useState<ThreatAlert | null>(null);
  const [commandOpen, setCommandOpen] = useState(false);
  const [authOpen, setAuthOpen] = useState(false);
  const [briefOpen, setBriefOpen] = useState(false);
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [assistantAlert, setAssistantAlert] = useState<ThreatAlert | null>(null);
  const [stackOpen, setStackOpen] = useState(false);
  const [stackItems, setStackItems] = useState<string[]>(() => loadGuestStack());
  const [myStackOnly, setMyStackOnly] = useState(false);
  const [kevOnly, setKevOnly] = useState(false);
  const [kevCveIds, setKevCveIds] = useState<Set<string>>(() => new Set());
  const [triageMap, setTriageMap] = useState<TriageMap>(() => loadTriageMap());
  const [unreadAlertCount, setUnreadAlertCount] = useState(0);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [toast, setToast] = useState<{ text: string; type: "info" | "success" | "warn" } | null>(
    null
  );

  const [isLoading, setIsLoading] = useState(() => !readSwrCache()?.analytics);
  const [isTableLoading, setIsTableLoading] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);
  const [autoSync, setAutoSync] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("threatwatch_autosync");
      return saved === null ? true : saved === "true";
    } catch {
      return true;
    }
  });
  const [error, setError] = useState<string | null>(null);

  const searchInputRef = useRef<HTMLInputElement>(null);

  // Sync dark mode class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [darkMode]);

  // Global keyboard shortcuts: `Ctrl+K` / `Cmd+K` command palette, `/` focuses search bar
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
        return;
      }
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) {
        return;
      }
      e.preventDefault();
      if (activeTab !== "overview" && activeTab !== "feed") {
        setActiveTab("feed");
        setTimeout(() => searchInputRef.current?.focus(), 60);
      } else {
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [activeTab]);

  // Debounce search input
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQuery(filters.q), 260);
    return () => clearTimeout(timer);
  }, [filters.q]);

  // Auto-dismiss toast
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  const showToast = useCallback(
    (text: string, type: "info" | "success" | "warn" = "info") => {
      setToast({ text, type });
    },
    []
  );

  // Refinement 3: Register graceful 401 session expiry handler
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setUnreadAlertCount(0);
      setThreats((prev) => prev.map((a) => ({ ...a, is_bookmarked: false })));
      setSelectedAlert((prev) => (prev ? { ...prev, is_bookmarked: false } : prev));
      showToast("Session expired. Please sign in again.", "warn");
    });
    return () => setUnauthorizedHandler(null);
  }, [showToast]);

  // Restore session if a stored JWT exists
  useEffect(() => {
    if (!getStoredToken()) return;
    api
      .fetchMe()
      .then((profile) => {
        setUser(profile);
        return Promise.all([
          api.fetchStack().then((s) => setStackItems(s.items)).catch(() => {}),
          api.fetchAlertNotifications().then((n) => setUnreadAlertCount(n.unread_count)).catch(() => {}),
        ]);
      })
      .catch(() => {
        // 401 already handled gracefully by unauthorizedHandler
      });
  }, []);

  const loadCoreData = useCallback(async () => {
    try {
      setError(null);
      const [analyticsRes, sourcesRes, statusRes, allAlertsRes] = await Promise.all([
        api.fetchAnalytics(),
        api.fetchSources(),
        api.fetchStatus().catch(() => null),
        api.fetchThreats({ sort: "newest" }, 1, 5000).catch(() => null),
      ]);
      setAnalytics(analyticsRes);
      setSources(sourcesRes);
      const syncedAt = statusRes?.last_synced_at ?? analyticsRes.last_synced_at ?? null;
      const msg = statusRes?.status_message ?? "";
      setLastSyncedAt(syncedAt);
      if (statusRes) {
        setStatusMessage(msg);
      }
      if (allAlertsRes) {
        setAllAlerts(allAlertsRes.items);
        // Reuse single response for unfiltered views to cut initial payload in HALF
        setThreats((prev) => (prev.length <= 200 ? allAlertsRes.items : prev));
        writeSwrCache({
          analytics: analyticsRes,
          sources: sourcesRes,
          alerts: allAlertsRes.items,
          lastSyncedAt: syncedAt,
          statusMessage: msg,
        });
      }
      setIsLoading(false);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to backend API. Ensure FastAPI is running on port 8000."
      );
      setIsLoading(false);
    }
  }, []);

  const hasInitialUnfilteredLoadRef = useRef(false);
  const threatsRequestIdRef = useRef(0);

  const loadThreats = useCallback(
    async (bookmarkedOnly = false) => {
      const requestId = ++threatsRequestIdRef.current;
      const isDefaultUnfiltered =
        !bookmarkedOnly &&
        filters.severity === "All" &&
        filters.threat_type === "All" &&
        filters.source === "All" &&
        filters.sort === "newest" &&
        debouncedQuery.trim() === "";

      // Skip redundant duplicate /api/threats call on initial mount (loadCoreData handles it!)
      if (!hasInitialUnfilteredLoadRef.current && isDefaultUnfiltered) {
        hasInitialUnfilteredLoadRef.current = true;
        return;
      }
      hasInitialUnfilteredLoadRef.current = true;

      if (isDefaultUnfiltered && allAlerts.length > 0) {
        setThreats(allAlerts);
        return;
      }

      setIsTableLoading(true);
      try {
        const res = await api.fetchThreats(
          {
            ...filters,
            q: debouncedQuery,
            bookmarked_only: bookmarkedOnly,
          },
          1,
          5000
        );
        // Ignore stale out-of-order responses when user clicks filter pills rapidly
        if (requestId !== threatsRequestIdRef.current) return;
        setThreats(res.items);
      } catch (err) {
        if (requestId !== threatsRequestIdRef.current) return;
        setError(err instanceof Error ? err.message : "Failed to load threat alerts.");
      } finally {
        if (requestId === threatsRequestIdRef.current) {
          setIsTableLoading(false);
          setIsLoading(false);
        }
      }
    },
    [filters.severity, filters.threat_type, filters.source, filters.sort, debouncedQuery, allAlerts]
  );

  useEffect(() => {
    loadCoreData();
  }, [loadCoreData]);

  useEffect(() => {
    loadThreats(activeTab === "bookmarks");
  }, [activeTab, loadThreats]);

  // Controllable background auto-sync (5m interval)
  useEffect(() => {
    if (!autoSync) return;
    const interval = setInterval(async () => {
      try {
        const res = await api.syncFeeds();
        setStatusMessage(res.status_message);
        setLastSyncedAt(res.last_synced_at);
        await loadCoreData();
        await loadThreats(activeTab === "bookmarks");
        if (res.new_alerts > 0) {
          showToast(
            `${res.new_alerts} new live threat alert${res.new_alerts !== 1 ? "s" : ""} ingested.`,
            "success"
          );
        }
      } catch {
        // Silent retry on next interval so UX is never interrupted
      }
    }, 5 * 60 * 1000);
    return () => clearInterval(interval);
  }, [autoSync, activeTab, loadCoreData, loadThreats, showToast]);

  const handleSync = async () => {
    setIsSyncing(true);
    try {
      const res = await api.syncFeeds();
      setStatusMessage(res.status_message);
      setLastSyncedAt(res.last_synced_at);
      await loadCoreData();
      await loadThreats(activeTab === "bookmarks");
      if (user) {
        api.fetchAlertNotifications().then((n) => setUnreadAlertCount(n.unread_count)).catch(() => {});
      }
      showToast(
        res.mode === "live"
          ? `Synced ${res.feeds_succeeded}/${res.feeds_attempted} live RSS feeds (${res.new_alerts} new).`
          : "RSS feeds unavailable — running safely in Offline Sample Mode.",
        res.mode === "live" ? "success" : "warn"
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        showToast(err.message, "warn");
      } else {
        showToast("Sync request failed. Verify the FastAPI backend is running.", "warn");
      }
    } finally {
      setIsSyncing(false);
    }
  };

  const handleToggleBookmark = async (id: number) => {
    if (!user) {
      setAuthOpen(true);
      showToast("Sign in to save alerts to your private watchlist.", "info");
      return;
    }
    try {
      const res = await api.toggleBookmark(id);
      setThreats((prev) => {
        const updated = prev.map((a) =>
          a.id === id ? { ...a, is_bookmarked: res.is_bookmarked } : a
        );
        return activeTab === "bookmarks"
          ? updated.filter((a) => a.is_bookmarked)
          : updated;
      });
      setSelectedAlert((prev) =>
        prev && prev.id === id ? { ...prev, is_bookmarked: res.is_bookmarked } : prev
      );
      const refreshed = await api.fetchAnalytics();
      setAnalytics(refreshed);
      showToast(res.message, "info");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        return;
      }
      showToast("Could not update bookmark.", "warn");
    }
  };

  const handleAuthenticated = async (auth: AuthResponse, authMode: "login" | "register") => {
    setStoredToken(auth.access_token);
    setUser(auth.user);
    showToast(
      authMode === "register"
        ? `Account created! Welcome, ${auth.user.username}.`
        : `Welcome back, ${auth.user.username}.`,
      "success"
    );
    await Promise.all([
      api.fetchStack().then((s) => setStackItems(s.items)).catch(() => {}),
      api.fetchAlertNotifications().then((n) => setUnreadAlertCount(n.unread_count)).catch(() => {}),
    ]);
    await loadCoreData();
    await loadThreats(activeTab === "bookmarks");
  };

  const handleLogout = async () => {
    setStoredToken(null);
    setUser(null);
    setUnreadAlertCount(0);
    setStackItems(loadGuestStack());
    setMyStackOnly(false);
    showToast("Signed out safely.", "info");
    await loadCoreData();
    await loadThreats(activeTab === "bookmarks");
  };

  const handleSaveStack = async (nextItems: string[]) => {
    setStackItems(nextItems);
    if (!nextItems.length) {
      setMyStackOnly(false);
    }
    if (user) {
      try {
        const res = await api.saveStack(nextItems);
        setStackItems(res.items);
        showToast(`My Stack saved (${res.items.length} technologies).`, "success");
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return;
        showToast("Could not save stack to account.", "warn");
      }
    } else {
      saveGuestStack(nextItems);
      showToast(`My Stack saved locally (${nextItems.length} technologies).`, "success");
    }
  };

  const handleExportCsv = async () => {
    try {
      await api.downloadCsv({
        ...filters,
        q: debouncedQuery,
        bookmarked_only: activeTab === "bookmarks",
      });
      showToast("CSV Threat Brief downloaded.", "success");
    } catch (err) {
      showToast(
        err instanceof Error ? err.message : "Could not export CSV report.",
        "warn"
      );
    }
  };

  const handleExportStix = async () => {
    try {
      await api.downloadStix({
        ...filters,
        q: debouncedQuery,
        bookmarked_only: activeTab === "bookmarks",
      });
      showToast("STIX 2.1 Threat Bundle downloaded.", "success");
    } catch (err) {
      showToast(
        err instanceof Error ? err.message : "Could not export STIX 2.1 bundle.",
        "warn"
      );
    }
  };

  const handleKpiClick = (filter: "all" | "High" | "bookmarked") => {
    if (filter === "bookmarked") {
      setActiveTab("bookmarks");
      return;
    }
    setFilters((prev) => ({
      ...prev,
      severity: filter === "High" ? "High" : "All",
    }));
    setActiveTab("feed");
  };

  // Permalink support: auto-open alert drawer when visited with /?alert=<id>
  useEffect(() => {
    if (allAlerts.length === 0) return;
    const params = new URLSearchParams(window.location.search);
    const idParam = Number(params.get("alert"));
    if (!idParam || Number.isNaN(idParam)) return;
    const found = allAlerts.find((a) => a.id === idParam);
    if (found) {
      setSelectedAlert(found);
      params.delete("alert");
      const nextUrl = `${window.location.pathname}${params.toString() ? `?${params.toString()}` : ""}`;
      window.history.replaceState({}, "", nextUrl);
    }
  }, [allAlerts]);

  const handleUpdateTriage = useCallback(
    (alertId: number, status: TriageStatus, note: string) => {
      setTriageMap((prev) => {
        const next: TriageMap = {
          ...prev,
          [alertId]: {
            status,
            note,
            updatedAt: new Date().toISOString(),
          },
        };
        saveTriageMap(next);
        return next;
      });
      showToast(`Triage updated to ${status}.`, "success");
    },
    [showToast]
  );

  const handleResetFilters = () => {
    setFilters(INITIAL_FILTERS);
    setMyStackOnly(false);
    setKevOnly(false);
  };

  const mode = analytics?.mode ?? "offline_sample";

  // Memoized pool & filter computations (keeps typing/scrolling 60fps across 1,200+ alerts)
  const basePool = allAlerts.length > 0 ? allAlerts : threats;

  // Cross-reference unique CVE IDs across live alerts against official CISA KEV catalog
  useEffect(() => {
    const cveRe = /\bCVE-\d{4}-\d{4,7}\b/gi;
    const found = new Set<string>();
    for (const a of basePool) {
      const hits = `${a.title} ${a.summary}`.match(cveRe);
      if (hits) {
        for (const h of hits) found.add(h.toUpperCase());
      }
    }
    const list = Array.from(found).slice(0, 500);
    if (list.length === 0) return;

    let cancelled = false;
    api
      .matchKevIds(list)
      .then((res) => {
        if (!cancelled && res.available) {
          setKevCveIds(new Set(res.matched_kev_ids));
        }
      })
      .catch(() => {
        // Silent graceful fallback if CISA catalog is unreachable
      });
    return () => {
      cancelled = true;
    };
  }, [basePool]);

  const stackMatchCount = useMemo(() => {
    if (stackItems.length === 0) return 0;
    let count = 0;
    for (const a of basePool) {
      if (matchAlertToStack(a, stackItems).length > 0) count += 1;
    }
    return count;
  }, [basePool, stackItems]);

  const kevMatchCount = useMemo(() => {
    if (kevCveIds.size === 0) return 0;
    const cveRe = /\bCVE-\d{4}-\d{4,7}\b/gi;
    let count = 0;
    for (const a of basePool) {
      const hits = `${a.title} ${a.summary}`.match(cveRe);
      if (hits && hits.some((h) => kevCveIds.has(h.toUpperCase()))) count += 1;
    }
    return count;
  }, [basePool, kevCveIds]);

  const displayedThreats = useMemo(() => {
    let list = threats;
    if (myStackOnly && stackItems.length > 0) {
      list = list.filter((a) => matchAlertToStack(a, stackItems).length > 0);
    }
    if (kevOnly && kevCveIds.size > 0) {
      const cveRe = /\bCVE-\d{4}-\d{4,7}\b/gi;
      list = list.filter((a) => {
        const hits = `${a.title} ${a.summary}`.match(cveRe);
        return Boolean(hits && hits.some((h) => kevCveIds.has(h.toUpperCase())));
      });
    }
    return list;
  }, [threats, myStackOnly, stackItems, kevOnly, kevCveIds]);

  // Dynamically compute severity pill counts scoped to active Search / Type / Source / Tab filters
  const severityCounts = useMemo(() => {
    if (allAlerts.length === 0) {
      return {
        all: analytics?.total_threats ?? threats.length,
        high: analytics?.high_risk ?? 0,
        medium: analytics?.medium_risk ?? 0,
        low: analytics?.low_risk ?? 0,
      };
    }
    const q = debouncedQuery.trim().toLowerCase();
    const typeLower = filters.threat_type.toLowerCase();
    let all = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const a of allAlerts) {
      if (activeTab === "bookmarks" && !a.is_bookmarked) continue;
      if (filters.threat_type !== "All" && a.threat_type.toLowerCase() !== typeLower) continue;
      if (filters.source !== "All" && a.source !== filters.source) continue;
      if (q) {
        const hay = `${a.title} ${a.summary} ${a.source} ${a.matched_keyword} ${a.threat_type}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      all += 1;
      if (a.severity === "High") high += 1;
      else if (a.severity === "Medium") medium += 1;
      else low += 1;
    }
    return { all, high, medium, low };
  }, [allAlerts, analytics, threats.length, activeTab, filters.threat_type, filters.source, debouncedQuery]);

  return (
    <div className="min-h-screen text-slate-900 dark:text-slate-100 soc-grid-bg transition-colors duration-200">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        bookmarkCount={analytics?.bookmarked ?? 0}
        highRiskCount={analytics?.high_risk ?? 0}
        unreadAlertCount={unreadAlertCount}
        totalSynced={analytics?.total_threats ?? 0}
        user={user}
      />

      <div
        className={`flex flex-col min-h-screen transition-[padding] duration-200 ease-out ${
          sidebarCollapsed ? "lg:pl-[72px]" : "lg:pl-60"
        }`}
      >
        <Header
          mode={mode}
          isSyncing={isSyncing}
          autoSync={autoSync}
          darkMode={darkMode}
          lastSyncedAt={lastSyncedAt}
          user={user}
          onSync={handleSync}
          onToggleAutoSync={() => {
            setAutoSync((prev) => {
              const next = !prev;
              try {
                localStorage.setItem("threatwatch_autosync", String(next));
              } catch {
                // Ignore storage errors
              }
              showToast(
                next ? "Auto-sync enabled (every 5m)." : "Auto-sync paused.",
                "info"
              );
              return next;
            });
          }}
          onToggleTheme={() => setDarkMode((d) => !d)}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onExportCsv={handleExportCsv}
          onOpenCommandPalette={() => setCommandOpen(true)}
          onOpenAuth={() => setAuthOpen(true)}
          onLogout={handleLogout}
          statusMessage={statusMessage}
        />

        {/* Live Scrolling High-Risk Threat Ticker (always from unfiltered live feed) */}
        {(allAlerts.length > 0 || threats.length > 0) && (
          <ThreatTicker
            alerts={allAlerts.length > 0 ? allAlerts : threats}
            onSelect={setSelectedAlert}
            onViewAllHigh={() => {
              setFilters((prev) => ({ ...prev, severity: "High", threat_type: "All" }));
              setActiveTab("feed");
            }}
          />
        )}

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto space-y-6">
          {/* Error Banner */}
          {error && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 flex items-start gap-3 text-rose-700 dark:text-rose-300 backdrop-blur-md">
              <AlertCircle className="h-5 w-5 shrink-0 mt-0.5" />
              <div className="text-xs sm:text-sm">
                <p className="font-semibold">Backend Connection Error</p>
                <p className="opacity-90 mt-0.5">{error}</p>
              </div>
            </div>
          )}

          {/* Toast Notification */}
          {toast && (
            <div
              className={`fixed bottom-20 right-5 z-50 inline-flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-medium shadow-2xl backdrop-blur-xl animate-toast-in ${
                toast.type === "success"
                  ? "bg-emerald-950/95 border-emerald-500/35 text-emerald-100"
                  : toast.type === "warn"
                    ? "bg-amber-950/95 border-amber-500/35 text-amber-100"
                    : "bg-[#12161f] border-blue-500/30 text-slate-100"
              }`}
            >
              {toast.type === "success" ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
              ) : toast.type === "warn" ? (
                <AlertCircle className="h-4 w-4 text-amber-400 shrink-0" />
              ) : (
                <Info className="h-4 w-4 text-[#3b82f6] shrink-0" />
              )}
              <span>{toast.text}</span>
            </div>
          )}

          {/* OVERVIEW — Clean 3-second executive scan */}
          {activeTab === "overview" && (
            <div className="space-y-5 animate-fade-in">
              {isLoading || !analytics ? (
                <>
                  <KpiSkeleton />
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <ChartSkeleton />
                    <ChartSkeleton />
                  </div>
                  <TableSkeleton rows={6} />
                </>
              ) : (
                <>
                  {/* 1. Compact Executive Summary Row (with My Stack + Export CSV) */}
                  <OverviewHero
                    analytics={analytics}
                    user={user}
                    stackCount={stackItems.length}
                    stackMatchCount={stackMatchCount}
                    onNavigate={setActiveTab}
                    onExportCsv={handleExportCsv}
                    onExportStix={handleExportStix}
                    onOpenBrief={() => setBriefOpen(true)}
                    onOpenStack={() => setStackOpen(true)}
                  />

                  {/* 2. 4 Calm Monochrome KPI Cards */}
                  <KpiCards analytics={analytics} onCardClick={handleKpiClick} />

                  {/* 3. 2 Core Charts Side-by-Side */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <ThreatTrendAreaChart analytics={analytics} darkMode={darkMode} />
                    <ThreatTypeDonutChart analytics={analytics} darkMode={darkMode} />
                  </div>

                  {/* 4. Recent Priority Alerts (High/Medium) */}
                  {isTableLoading ? (
                    <TableSkeleton rows={6} />
                  ) : (
                    <div className="space-y-3">
                      <ThreatTable
                        alerts={(allAlerts.length > 0 ? allAlerts : threats)
                          .filter((a) => a.severity === "High" || a.severity === "Medium")
                          .slice(0, 12)}
                        title="Recent Priority Alerts"
                        stackItems={stackItems}
                        kevCveIds={kevCveIds}
                        triageMap={triageMap}
                        onSelect={setSelectedAlert}
                        onToggleBookmark={handleToggleBookmark}
                      />
                      <div className="flex justify-end">
                        <button
                          type="button"
                          onClick={() => setActiveTab("feed")}
                          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#2563eb] dark:text-[#60a5fa] hover:underline"
                        >
                          View All in Threat Feed
                          <ArrowRight className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {/* THREAT FEED */}
          {activeTab === "feed" && (
            <div className="space-y-5 animate-fade-in">
              <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
                <div>
                  <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 font-semibold">
                    Live Triage
                  </p>
                  <h2 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50 mt-0.5">
                    Full Threat Feed
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Click any row to inspect the full summary, matched keyword, and classification rule.
                  </p>
                </div>
              </div>
              <FilterBar
                filters={filters}
                sources={sources}
                severityCounts={severityCounts}
                myStackOnly={myStackOnly}
                stackMatchCount={stackMatchCount}
                stackConfigured={stackItems.length > 0}
                onToggleMyStack={() => setMyStackOnly((prev) => !prev)}
                onOpenStackModal={() => setStackOpen(true)}
                kevOnly={kevOnly}
                kevMatchCount={kevMatchCount}
                onToggleKevOnly={() => setKevOnly((prev) => !prev)}
                searchInputRef={searchInputRef}
                onChange={setFilters}
                onReset={handleResetFilters}
                resultCount={displayedThreats.length}
              />
              {isTableLoading ? (
                <TableSkeleton rows={8} />
              ) : displayedThreats.length === 0 ? (
                <EmptyState
                  icon={Radio}
                  title="No alerts match these filters"
                  description="Adjust your filters or click Sync Feeds in the header to pull the latest public cybersecurity advisories."
                  actionLabel="Clear Filters"
                  onAction={handleResetFilters}
                />
              ) : (
                <ThreatTable
                  alerts={displayedThreats}
                  title={
                    kevOnly
                      ? "CISA Known Exploited Vulnerabilities (KEV)"
                      : myStackOnly
                        ? "Alerts Affecting Your Stack"
                        : "All Tracked Threat Alerts"
                  }
                  stackItems={stackItems}
                  kevCveIds={kevCveIds}
                  triageMap={triageMap}
                  onSelect={setSelectedAlert}
                  onToggleBookmark={handleToggleBookmark}
                />
              )}
            </div>
          )}

          {/* IOC EXPLORER */}
          {activeTab === "ioc-explorer" && (
            <IocExplorerPage
              alerts={allAlerts.length > 0 ? allAlerts : threats}
              onSelectAlert={setSelectedAlert}
              onCopied={(msg) => showToast(msg, "success")}
            />
          )}

          {/* CAMPAIGNS & THREAT ACTORS */}
          {activeTab === "campaigns" && (
            <CampaignsPage
              alerts={allAlerts.length > 0 ? allAlerts : threats}
              onSelectAlert={setSelectedAlert}
              onFilterFeed={(q) => {
                setFilters((prev) => ({ ...prev, q, threat_type: "All", severity: "All" }));
                setActiveTab("feed");
              }}
              onAskAi={(alert) => {
                setAssistantAlert(alert);
                setAssistantOpen(true);
              }}
            />
          )}

          {/* ALERT RULES */}
          {activeTab === "alerts" && (
            <AlertRulesPage
              user={user}
              stackItems={stackItems}
              allAlerts={allAlerts.length > 0 ? allAlerts : threats}
              onOpenAuth={() => setAuthOpen(true)}
              onSelectAlert={setSelectedAlert}
              onUnreadCountChange={setUnreadAlertCount}
              onToast={showToast}
            />
          )}

          {/* BOOKMARKS */}
          {activeTab === "bookmarks" && (
            <div className="space-y-5 animate-fade-in">
              <div>
                <p className="text-[10px] font-mono uppercase tracking-[0.14em] text-amber-600 dark:text-amber-400 font-semibold">
                  Watchlist
                </p>
                <h2 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50 mt-0.5">
                  Bookmarked Watchlist
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Threat alerts saved to SQLite for follow-up analysis and brief reporting.
                </p>
              </div>
              {isTableLoading ? (
                <TableSkeleton rows={4} />
              ) : threats.length === 0 ? (
                <EmptyState
                  icon={Bookmark}
                  title={user ? "Your watchlist is empty" : "Sign in to view your watchlist"}
                  description={
                    user
                      ? "Bookmark high-priority alerts from the Threat Feed to keep them pinned privately in your account."
                      : "Create a free analyst account or sign in to save personal bookmarks isolated to your profile."
                  }
                  actionLabel={user ? "Browse Threat Feed" : "Sign In / Register"}
                  onAction={() => (user ? setActiveTab("feed") : setAuthOpen(true))}
                />
              ) : (
                <ThreatTable
                  alerts={threats}
                  title="Saved Threat Alerts"
                  onSelect={setSelectedAlert}
                  onToggleBookmark={handleToggleBookmark}
                />
              )}
            </div>
          )}

          {/* ANALYTICS */}
          {activeTab === "analytics" &&
            (analytics ? (
              <AnalyticsPage
                analytics={analytics}
                alerts={allAlerts.length > 0 ? allAlerts : threats}
                darkMode={darkMode}
                onSelectAlert={setSelectedAlert}
                onDrillDown={(type, severity) => {
                  setFilters((prev) => ({ ...prev, threat_type: type, severity }));
                  setActiveTab("feed");
                }}
                onSelectSource={(source) => {
                  setFilters((prev) => ({ ...prev, source }));
                  setActiveTab("feed");
                }}
                onSelectKeyword={(kw) => {
                  setFilters((prev) => ({ ...prev, q: kw }));
                  if (kw) setActiveTab("feed");
                }}
              />
            ) : (
              <div className="space-y-4">
                <KpiSkeleton />
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <ChartSkeleton />
                  <ChartSkeleton />
                </div>
              </div>
            ))}

          {/* ABOUT */}
          {activeTab === "about" && (
            <div className="animate-fade-in">
              <AboutPage />
            </div>
          )}
        </main>

        <footer className="px-6 py-4 pb-20 sm:pb-4 sm:pr-32 border-t border-slate-200/80 dark:border-white/[0.06] text-xs text-slate-500 dark:text-slate-500 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>
            Cyber Threat News Dashboard · Built by{" "}
            <strong className="text-slate-700 dark:text-slate-300">Naresh Kumar M</strong>{" "}
            (B.E. Computer Science &amp; Engineering)
          </span>
          <span className="font-mono text-[11px]">
            <kbd className="rounded border border-slate-300 dark:border-white/15 px-1 py-0.5 text-[10px]">Ctrl+K</kbd> commands ·{" "}
            <kbd className="rounded border border-slate-300 dark:border-white/15 px-1 py-0.5 text-[10px]">/</kbd> search ·{" "}
            <kbd className="rounded border border-slate-300 dark:border-white/15 px-1 py-0.5 text-[10px]">Esc</kbd> close
          </span>
        </footer>
      </div>

      {/* Slide-over Detail Drawer */}
      <ThreatDrawer
        alert={selectedAlert}
        stackItems={stackItems}
        triageRecord={selectedAlert ? getAlertTriage(triageMap, selectedAlert.id) : undefined}
        onUpdateTriage={handleUpdateTriage}
        onClose={() => setSelectedAlert(null)}
        onToggleBookmark={handleToggleBookmark}
        onCopied={(msg) => showToast(msg, "success")}
        onAskAi={(alert) => {
          setAssistantAlert(alert);
          setAssistantOpen(true);
        }}
      />

      {/* Personal Tech-Stack Exposure Matcher Modal */}
      <MyStackModal
        open={stackOpen}
        onClose={() => setStackOpen(false)}
        items={stackItems}
        isSignedIn={Boolean(user)}
        onSave={handleSaveStack}
      />

      {/* Floating AI Copilot Launch Button (Single Steel Blue Accent) */}
      <button
        type="button"
        onClick={() => setAssistantOpen(true)}
        title="Open ThreatWatch AI Copilot"
        className="print:hidden fixed bottom-5 right-5 z-30 inline-flex items-center gap-2 rounded-full bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] text-white px-4 py-2.5 text-xs font-medium shadow-modal transition-colors"
      >
        <Sparkles className="h-4 w-4" />
        <span>Ask AI</span>
      </button>

      {/* AI Threat Copilot Drawer */}
      <AiAssistantDrawer
        open={assistantOpen}
        onClose={() => setAssistantOpen(false)}
        focusedAlert={assistantAlert}
        allAlerts={allAlerts.length > 0 ? allAlerts : threats}
        stackItems={stackItems}
        onSelectAlert={(a) => {
          setSelectedAlert(a);
          setAssistantOpen(false);
        }}
        onClearFocus={() => setAssistantAlert(null)}
        onToast={showToast}
      />

      {/* Command Palette (Ctrl+K) */}
      <CommandPalette
        open={commandOpen}
        onClose={() => setCommandOpen(false)}
        alerts={threats}
        darkMode={darkMode}
        onNavigate={setActiveTab}
        onSelectAlert={setSelectedAlert}
        onSync={handleSync}
        onExportCsv={handleExportCsv}
        onToggleTheme={() => setDarkMode((d) => !d)}
      />

      {/* Analyst Sign In / Register Modal */}
      <AuthModal
        open={authOpen}
        onClose={() => setAuthOpen(false)}
        onAuthenticated={handleAuthenticated}
      />

      {/* Executive Threat Intelligence Brief Modal */}
      {analytics && (
        <ThreatBriefModal
          open={briefOpen}
          onClose={() => setBriefOpen(false)}
          analytics={analytics}
          alerts={allAlerts.length > 0 ? allAlerts : threats}
          onCopied={(msg) => showToast(msg, "success")}
        />
      )}
    </div>
  );
}

export default App;
