import type {
  AlertNotification,
  AlertNotificationsResponse,
  AlertRule,
  AlertRuleInput,
  AnalyticsResponse,
  AssistantChatResponse,
  AssistantStatusResponse,
  AuthResponse,
  BookmarkToggleResponse,
  CveEnrichmentResponse,
  MitreSigmaResponse,
  SyncStatusResponse,
  ThreatAlert,
  ThreatFilters,
  ThreatListResponse,
  UserProfile,
} from "../types/threat";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "";
const TOKEN_KEY = "threatwatch_jwt";

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null) {
  try {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // Ignore storage quota / privacy errors
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

function buildQuery(params: Record<string, string | number | boolean | undefined>): string {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== "" && value !== "All") {
      qs.set(key, String(value));
    }
  });
  const str = qs.toString();
  return str ? `?${str}` : "";
}

async function request<T>(
  path: string,
  init?: RequestInit,
  options?: { handleUnauthorized?: boolean }
): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...((init?.headers as Record<string, string>) ?? {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });

  if (!response.ok) {
    let message = `API error (${response.status})`;
    try {
      const json = (await response.json()) as { detail?: string };
      if (json?.detail) message = json.detail;
    } catch {
      const text = await response.text().catch(() => "");
      if (text) message = text;
    }

    // Refinement 3: Graceful 401 Session Expiry handling for authenticated requests
    if (response.status === 401 && token && options?.handleUnauthorized !== false) {
      setStoredToken(null);
      unauthorizedHandler?.();
    }

    throw new ApiError(message, response.status);
  }

  return response.json() as Promise<T>;
}

export const api = {
  // Auth
  register(email: string, username: string, password: string) {
    return request<AuthResponse>(
      "/api/auth/register",
      {
        method: "POST",
        body: JSON.stringify({ email, username, password }),
      },
      { handleUnauthorized: false }
    );
  },

  login(email: string, password: string) {
    return request<AuthResponse>(
      "/api/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      },
      { handleUnauthorized: false }
    );
  },

  fetchMe() {
    return request<UserProfile>("/api/auth/me");
  },

  // Feeds & Threats
  fetchThreats(filters: Partial<ThreatFilters> = {}, page = 1, pageSize = 5000) {
    const query = buildQuery({
      q: filters.q,
      severity: filters.severity,
      threat_type: filters.threat_type,
      source: filters.source,
      sort: filters.sort ?? "newest",
      bookmarked_only: filters.bookmarked_only ? true : undefined,
      page,
      page_size: pageSize,
    });
    return request<ThreatListResponse>(`/api/threats${query}`);
  },

  fetchBookmarks() {
    return request<ThreatAlert[]>("/api/bookmarks");
  },

  toggleBookmark(threatId: number) {
    return request<BookmarkToggleResponse>(`/api/bookmarks/${threatId}/toggle`, {
      method: "POST",
    });
  },

  fetchSources() {
    return request<string[]>("/api/sources");
  },

  fetchAnalytics() {
    return request<AnalyticsResponse>("/api/analytics");
  },

  fetchStatus() {
    return request<SyncStatusResponse>("/api/status");
  },

  syncFeeds() {
    return request<SyncStatusResponse>("/api/sync", { method: "POST" });
  },

  fetchAssistantStatus() {
    return request<AssistantStatusResponse>("/api/assistant/status");
  },

  chatAssistant(
    message: string,
    alertId?: number,
    history: Array<{ role: "user" | "assistant"; content: string }> = [],
    mode: "concise" | "detailed" | "executive" = "concise",
    stackItems: string[] = [],
    imageBase64?: string,
    imageMimeType?: string,
    images: Array<{ base64: string; mime_type: string }> = []
  ) {
    return request<AssistantChatResponse>("/api/assistant/chat", {
      method: "POST",
      body: JSON.stringify({
        message,
        alert_id: alertId ?? null,
        history,
        mode,
        stack_items: stackItems,
        image_base64: imageBase64 ?? null,
        image_mime_type: imageMimeType ?? null,
        images,
      }),
    });
  },

  fetchStack() {
    return request<{ items: string[] }>("/api/stack");
  },

  saveStack(items: string[]) {
    return request<{ items: string[] }>("/api/stack", {
      method: "PUT",
      body: JSON.stringify({ items }),
    });
  },

  mapMitreSigma(payload: {
    title: string;
    summary: string;
    threat_type: string;
    severity: string;
    matched_keywords: string[];
  }) {
    return request<MitreSigmaResponse>("/api/ai/mitre-sigma", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  // Incident Watchlist & Alert Rules
  fetchAlertRules() {
    return request<AlertRule[]>("/api/alert-rules");
  },

  createAlertRule(payload: AlertRuleInput) {
    return request<AlertRule>("/api/alert-rules", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateAlertRule(ruleId: number, payload: AlertRuleInput) {
    return request<AlertRule>(`/api/alert-rules/${ruleId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  },

  deleteAlertRule(ruleId: number) {
    return request<{ deleted: boolean; id: number }>(`/api/alert-rules/${ruleId}`, {
      method: "DELETE",
    });
  },

  testAlertRule(ruleId: number) {
    return request<{ rule_id: number; new_matches: number; notifications: AlertNotification[] }>(
      `/api/alert-rules/${ruleId}/test`,
      { method: "POST" }
    );
  },

  fetchAlertNotifications() {
    return request<AlertNotificationsResponse>("/api/alert-rules/notifications");
  },

  markAlertNotificationsRead(notificationId?: number) {
    return request<{ updated: number }>("/api/alert-rules/notifications/mark-read", {
      method: "POST",
      body: JSON.stringify({ notification_id: notificationId ?? null }),
    });
  },

  // Official CISA KEV & FIRST.org EPSS Enrichment
  enrichCve(cveId: string) {
    return request<CveEnrichmentResponse>(
      `/api/enrichment/cve/${encodeURIComponent(cveId)}`
    );
  },

  matchKevIds(cveIds: string[]) {
    return request<{ available: boolean; matched_kev_ids: string[] }>(
      "/api/enrichment/kev/match",
      {
        method: "POST",
        body: JSON.stringify({ cve_ids: cveIds }),
      }
    );
  },

  fetchKevSummary() {
    return request<{
      available: boolean;
      catalog_version: string;
      date_released: string;
      total_known_exploited: number;
      checked_at: string;
    }>("/api/enrichment/kev/summary");
  },

  async downloadCsv(filters: Partial<ThreatFilters> = {}) {
    const query = buildQuery({
      q: filters.q,
      severity: filters.severity,
      threat_type: filters.threat_type,
      source: filters.source,
      bookmarked_only: filters.bookmarked_only ? true : undefined,
    });
    const token = getStoredToken();
    const res = await fetch(`${API_BASE}/api/export/csv${query}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      if (res.status === 401 && token) {
        setStoredToken(null);
        unauthorizedHandler?.();
      }
      throw new ApiError(
        res.status === 429
          ? "Rate limit exceeded. Please wait a moment before exporting again."
          : `Export failed (${res.status})`,
        res.status
      );
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyber_threat_brief_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  async downloadStix(filters: Partial<ThreatFilters> = {}) {
    const query = buildQuery({
      q: filters.q,
      severity: filters.severity,
      threat_type: filters.threat_type,
      source: filters.source,
      bookmarked_only: filters.bookmarked_only ? true : undefined,
    });
    const token = getStoredToken();
    const res = await fetch(`${API_BASE}/api/export/stix${query}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      if (res.status === 401 && token) {
        setStoredToken(null);
        unauthorizedHandler?.();
      }
      throw new ApiError(
        res.status === 429
          ? "Rate limit exceeded. Please wait a moment before exporting again."
          : `STIX export failed (${res.status})`,
        res.status
      );
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `threatwatch_stix21_bundle_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  getCsvExportUrl(filters: Partial<ThreatFilters> = {}) {
    const query = buildQuery({
      q: filters.q,
      severity: filters.severity,
      threat_type: filters.threat_type,
      source: filters.source,
      bookmarked_only: filters.bookmarked_only ? true : undefined,
    });
    return `${API_BASE}/api/export/csv${query}`;
  },
};
