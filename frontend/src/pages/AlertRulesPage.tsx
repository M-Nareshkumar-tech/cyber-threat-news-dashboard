import { useCallback, useEffect, useState } from "react";
import {
  Bell,
  CheckCheck,
  Edit3,
  Layers,
  Mail,
  Pause,
  Play,
  Plus,
  Trash2,
  Webhook,
  X,
  Zap,
} from "lucide-react";
import { api } from "../services/api";
import type {
  AlertNotification,
  AlertRule,
  AlertRuleChannel,
  AlertRuleInput,
  ThreatAlert,
  UserProfile,
} from "../types/threat";
import { SeverityBadge } from "../components/Badges";

function formatRelativeTime(isoDate: string): string {
  const date = new Date(isoDate);
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return "just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return date.toLocaleDateString("en-US", { month: "short", day: "numeric" });
}

interface AlertRulesPageProps {
  user: UserProfile | null;
  stackItems: string[];
  allAlerts: ThreatAlert[];
  onOpenAuth: () => void;
  onSelectAlert: (alert: ThreatAlert) => void;
  onUnreadCountChange: (count: number) => void;
  onToast: (text: string, type?: "info" | "success" | "warn") => void;
}

const THREAT_TYPE_OPTIONS = [
  "All",
  "Zero-Day",
  "Ransomware",
  "CVE",
  "Malware",
  "Spyware",
  "Phishing",
  "Data Breach",
  "Informational",
];

const EMPTY_FORM: AlertRuleInput = {
  name: "",
  keyword: "",
  min_severity: "High",
  threat_type: "All",
  match_my_stack: false,
  channel: "in_app",
  webhook_url: "",
  email_address: "",
  is_active: true,
};

function ChannelBadge({ channel }: { channel: string }) {
  if (channel === "webhook") {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-100 dark:bg-white/[0.04] px-2 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300">
        <Webhook className="h-3 w-3 text-[#2563eb] dark:text-[#60a5fa]" />
        Webhook
      </span>
    );
  }
  if (channel === "email") {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-100 dark:bg-white/[0.04] px-2 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300">
        <Mail className="h-3 w-3 text-[#2563eb] dark:text-[#60a5fa]" />
        Email
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-100 dark:bg-white/[0.04] px-2 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300">
      <Bell className="h-3 w-3 text-slate-500 dark:text-slate-400" />
      In-App
    </span>
  );
}

function DeliveryStatusTag({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    delivered: {
      label: "In-App",
      cls: "text-emerald-700 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
    webhook_sent: {
      label: "Webhook Sent",
      cls: "text-emerald-700 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
    webhook_queued: {
      label: "Webhook Logged",
      cls: "text-blue-700 dark:text-blue-400 bg-blue-500/10 border-blue-500/20",
    },
    webhook_failed: {
      label: "Webhook Failed",
      cls: "text-rose-700 dark:text-rose-400 bg-rose-500/10 border-rose-500/20",
    },
    email_queued: {
      label: "Email Queued",
      cls: "text-amber-700 dark:text-amber-400 bg-amber-500/10 border-amber-500/20",
    },
  };
  const info = map[status] ?? map.delivered;
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-mono ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function AlertRulesPage({
  user,
  stackItems,
  allAlerts,
  onOpenAuth,
  onSelectAlert,
  onUnreadCountChange,
  onToast,
}: AlertRulesPageProps) {
  const [subTab, setSubTab] = useState<"rules" | "notifications">("rules");
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [notifications, setNotifications] = useState<AlertNotification[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [loading, setLoading] = useState(false);

  const [formOpen, setFormOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null);
  const [form, setForm] = useState<AlertRuleInput>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<number | null>(null);

  const loadData = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const [rulesData, notifData] = await Promise.all([
        api.fetchAlertRules(),
        api.fetchAlertNotifications(),
      ]);
      setRules(rulesData);
      setNotifications(notifData.items);
      setUnreadCount(notifData.unread_count);
      onUnreadCountChange(notifData.unread_count);
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Failed to load alert rules.", "warn");
    } finally {
      setLoading(false);
    }
  }, [user, onToast, onUnreadCountChange]);

  useEffect(() => {
    if (user) {
      loadData();
    } else {
      setRules([]);
      setNotifications([]);
      setUnreadCount(0);
      onUnreadCountChange(0);
    }
  }, [user, loadData, onUnreadCountChange]);

  const openCreate = () => {
    setEditingRule(null);
    setForm({
      ...EMPTY_FORM,
      email_address: user?.email ?? "",
    });
    setFormError(null);
    setFormOpen(true);
  };

  const openEdit = (rule: AlertRule) => {
    setEditingRule(rule);
    setForm({
      name: rule.name,
      keyword: rule.keyword,
      min_severity: rule.min_severity,
      threat_type: rule.threat_type,
      match_my_stack: rule.match_my_stack,
      channel: rule.channel,
      webhook_url: rule.webhook_url,
      email_address: rule.email_address,
      is_active: rule.is_active,
    });
    setFormError(null);
    setFormOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) {
      setFormError("Please enter a rule name.");
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      if (editingRule) {
        await api.updateAlertRule(editingRule.id, form);
        onToast(`Updated rule "${form.name.trim()}"`, "success");
      } else {
        await api.createAlertRule(form);
        onToast(`Created alert rule "${form.name.trim()}"`, "success");
      }
      setFormOpen(false);
      await loadData();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to save rule.");
    } finally {
      setSaving(false);
    }
  };

  const handleToggleActive = async (rule: AlertRule) => {
    try {
      await api.updateAlertRule(rule.id, {
        name: rule.name,
        keyword: rule.keyword,
        min_severity: rule.min_severity,
        threat_type: rule.threat_type,
        match_my_stack: rule.match_my_stack,
        channel: rule.channel,
        webhook_url: rule.webhook_url,
        email_address: rule.email_address,
        is_active: !rule.is_active,
      });
      await loadData();
      onToast(
        `${rule.name} ${!rule.is_active ? "resumed" : "paused"}.`,
        "info"
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Could not update rule.", "warn");
    }
  };

  const handleDelete = async (rule: AlertRule) => {
    try {
      await api.deleteAlertRule(rule.id);
      await loadData();
      onToast(`Deleted rule "${rule.name}".`, "info");
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Could not delete rule.", "warn");
    }
  };

  const handleTest = async (rule: AlertRule) => {
    setTestingId(rule.id);
    try {
      const res = await api.testAlertRule(rule.id);
      await loadData();
      if (res.new_matches > 0) {
        onToast(
          `Rule "${rule.name}" matched ${res.new_matches} alert${res.new_matches === 1 ? "" : "s"}!`,
          "success"
        );
        setSubTab("notifications");
      } else {
        onToast(`No new unmatched alerts found for "${rule.name}".`, "info");
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Rule test failed.", "warn");
    } finally {
      setTestingId(null);
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await api.markAlertNotificationsRead();
      await loadData();
      onToast("Marked all triggered alerts as read.", "success");
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Could not mark read.", "warn");
    }
  };

  const handleOpenThreat = async (notif: AlertNotification) => {
    const found = allAlerts.find((a) => a.id === notif.threat_id);
    if (found) {
      onSelectAlert(found);
    }
    if (!notif.is_read) {
      try {
        await api.markAlertNotificationsRead(notif.id);
        await loadData();
      } catch {
        // Ignore read error
      }
    }
  };

  if (!user) {
    return (
      <div className="space-y-6 animate-fade-in">
        <div>
          <p className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#2563eb] dark:text-[#60a5fa] font-semibold">
            Automation
          </p>
          <h2 className="text-xl font-display font-semibold tracking-tight text-slate-900 dark:text-slate-50 mt-0.5">
            Incident Watchlist &amp; Alert Rules
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Automatically trigger in-app notifications, Slack/Discord webhooks, or email digests whenever incoming threats match your criteria or tech stack.
          </p>
        </div>

        <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] p-8 text-center max-w-xl mx-auto mt-10">
          <div className="mx-auto h-11 w-11 rounded-xl bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa] flex items-center justify-center mb-4">
            <Bell className="h-5 w-5" />
          </div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Sign in to manage automated alert rules
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-2 leading-relaxed">
            Alert rules, SSRF-safe webhook endpoints, and triggered notification history are isolated securely per analyst account via JWT authentication.
          </p>
          <button
            onClick={onOpenAuth}
            className="mt-5 inline-flex items-center gap-2 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] px-4 py-2 text-xs font-medium text-white transition-colors"
          >
            Sign In / Register
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <p className="text-[10px] font-mono uppercase tracking-[0.14em] text-[#2563eb] dark:text-[#60a5fa] font-semibold">
            Automation
          </p>
          <h2 className="text-xl font-display font-semibold tracking-tight text-slate-900 dark:text-slate-50 mt-0.5">
            Incident Watchlist &amp; Alert Rules
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Evaluated automatically on every live feed sync. Supports keyword/CVE matching, <span className="font-medium text-slate-700 dark:text-slate-300">My Stack ({stackItems.length})</span>, and Slack/Discord/JSON webhooks.
          </p>
        </div>

        <button
          onClick={openCreate}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] px-3.5 py-2 text-xs font-medium text-white transition-colors shrink-0"
        >
          <Plus className="h-4 w-4" />
          New Alert Rule
        </button>
      </div>

      {/* Sub-tabs */}
      <div className="flex items-center justify-between border-b border-[#d8e0ea] dark:border-white/[0.08]">
        <div className="flex items-center gap-1">
          <button
            onClick={() => setSubTab("rules")}
            className={`px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors ${
              subTab === "rules"
                ? "border-[#2563eb] dark:border-[#3b82f6] text-[#2563eb] dark:text-[#60a5fa]"
                : "border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
            }`}
          >
            Rules <span className="ml-1 font-mono tabular-nums text-[11px] opacity-80">{rules.length}</span>
          </button>
          <button
            onClick={() => setSubTab("notifications")}
            className={`px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors ${
              subTab === "notifications"
                ? "border-[#2563eb] dark:border-[#3b82f6] text-[#2563eb] dark:text-[#60a5fa]"
                : "border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
            }`}
          >
            Triggered Alerts
            {unreadCount > 0 && (
              <span className="ml-1.5 inline-flex items-center rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-mono font-semibold tabular-nums text-rose-600 dark:text-rose-400">
                {unreadCount}
              </span>
            )}
          </button>
        </div>

        {subTab === "notifications" && unreadCount > 0 && (
          <button
            onClick={handleMarkAllRead}
            className="inline-flex items-center gap-1.5 pb-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-[#2563eb] dark:hover:text-[#60a5fa] transition-colors"
          >
            <CheckCheck className="h-3.5 w-3.5" />
            Mark all read
          </button>
        )}
      </div>

      {/* Rules List */}
      {subTab === "rules" && (
        <div className="space-y-3">
          {loading && rules.length === 0 ? (
            <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] p-8 text-center text-xs text-slate-500">
              Loading alert rules...
            </div>
          ) : rules.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[#d8e0ea] dark:border-white/[0.10] bg-white dark:bg-[#12161f] p-10 text-center">
              <Bell className="h-7 w-7 mx-auto text-slate-400 dark:text-slate-500 mb-3" />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                No alert rules configured yet
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto">
                Create a rule like &ldquo;Critical Zero-Days&rdquo; or &ldquo;My Stack High-Risk&rdquo; to automatically catch and dispatch matching threats.
              </p>
              <button
                onClick={openCreate}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] px-3.5 py-2 text-xs font-medium text-white transition-colors"
              >
                <Plus className="h-3.5 w-3.5" />
                Create First Rule
              </button>
            </div>
          ) : (
            rules.map((rule) => (
              <div
                key={rule.id}
                className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] p-4 flex flex-col md:flex-row md:items-center justify-between gap-4 transition-colors hover:border-slate-300 dark:hover:border-white/[0.15]"
              >
                <div className="min-w-0 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`h-2 w-2 rounded-full ${
                        rule.is_active ? "bg-emerald-500" : "bg-slate-400 dark:bg-slate-600"
                      }`}
                    />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {rule.name}
                    </h3>
                    <SeverityBadge severity={rule.min_severity} />
                    <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] px-2 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300">
                      {rule.threat_type}
                    </span>
                    <ChannelBadge channel={rule.channel} />
                    {rule.match_my_stack && (
                      <span className="inline-flex items-center gap-1 rounded-md border border-blue-500/25 bg-blue-500/10 px-2 py-0.5 text-[11px] font-mono text-[#2563eb] dark:text-[#60a5fa]">
                        <Layers className="h-3 w-3" />
                        My Stack
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    {rule.keyword ? (
                      <span>Keyword: &ldquo;{rule.keyword}&rdquo;</span>
                    ) : (
                      <span>Any keyword</span>
                    )}
                    <span>Matches: {rule.match_count}</span>
                    {rule.last_triggered_at && (
                      <span>Last triggered: {formatRelativeTime(rule.last_triggered_at)}</span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={() => handleTest(rule)}
                    disabled={testingId === rule.id}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors disabled:opacity-50"
                    title="Run rule now against recent alerts"
                  >
                    <Zap className="h-3.5 w-3.5 text-[#2563eb] dark:text-[#60a5fa]" />
                    {testingId === rule.id ? "Testing..." : "Run Now"}
                  </button>
                  <button
                    onClick={() => handleToggleActive(rule)}
                    className="p-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
                    title={rule.is_active ? "Pause rule" : "Resume rule"}
                  >
                    {rule.is_active ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                  </button>
                  <button
                    onClick={() => openEdit(rule)}
                    className="p-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
                    title="Edit rule"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => handleDelete(rule)}
                    className="p-1.5 rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 transition-colors"
                    title="Delete rule"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Notifications List */}
      {subTab === "notifications" && (
        <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] overflow-hidden">
          {notifications.length === 0 ? (
            <div className="p-10 text-center">
              <Bell className="h-7 w-7 mx-auto text-slate-400 dark:text-slate-500 mb-3" />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                No triggered alerts yet
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Click &ldquo;Run Now&rdquo; on any rule or wait for the next live feed sync.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[#d8e0ea] dark:divide-white/[0.06]">
              {notifications.map((n) => (
                <button
                  key={n.id}
                  onClick={() => handleOpenThreat(n)}
                  className={`w-full text-left px-4 py-3.5 hover:bg-slate-50 dark:hover:bg-white/[0.03] transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${
                    !n.is_read ? "border-l-2 border-l-[#2563eb] dark:border-l-[#3b82f6] bg-blue-500/[0.03]" : ""
                  }`}
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={n.severity} />
                      <span className="text-[11px] font-mono text-[#2563eb] dark:text-[#60a5fa] font-medium">
                        {n.rule_name}
                      </span>
                      <DeliveryStatusTag status={n.delivery_status} />
                    </div>
                    <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                      {n.threat_title}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 font-mono truncate">
                      {n.matched_reason} · {n.source}
                    </p>
                  </div>
                  <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                    {formatRelativeTime(n.created_at)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Create / Edit Rule Modal */}
      {formOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-sm p-4"
          onClick={() => setFormOpen(false)}
        >
          <div
            className="w-full max-w-lg rounded-2xl border border-[#d8e0ea] dark:border-white/[0.10] bg-white dark:bg-[#12161f] shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-6 py-4 border-b border-[#d8e0ea] dark:border-white/[0.08]">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {editingRule ? "Edit Alert Rule" : "New Incident Alert Rule"}
              </h3>
              <button
                onClick={() => setFormOpen(false)}
                className="p-1 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-white/[0.06]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSave} className="p-6 space-y-4">
              {formError && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                  {formError}
                </div>
              )}

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                  Rule Name
                </label>
                <input
                  type="text"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="e.g., Critical Chrome Zero-Days"
                  className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-slate-50 dark:bg-[#0e1118] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#2563eb]/40"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                    Minimum Severity
                  </label>
                  <select
                    value={form.min_severity}
                    onChange={(e) => setForm({ ...form, min_severity: e.target.value })}
                    className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-slate-50 dark:bg-[#0e1118] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#2563eb]/40"
                  >
                    <option value="High">High only</option>
                    <option value="Medium">Medium &amp; High</option>
                    <option value="Low">All severities (Low+)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                    Threat Type
                  </label>
                  <select
                    value={form.threat_type}
                    onChange={(e) => setForm({ ...form, threat_type: e.target.value })}
                    className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-slate-50 dark:bg-[#0e1118] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#2563eb]/40"
                  >
                    {THREAT_TYPE_OPTIONS.map((t) => (
                      <option key={t} value={t}>
                        {t === "All" ? "All Types" : t}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                  Keyword / CVE Match (Optional)
                </label>
                <input
                  type="text"
                  value={form.keyword}
                  onChange={(e) => setForm({ ...form, keyword: e.target.value })}
                  placeholder="e.g., CVE-2026, Chrome, Fortinet, ransomware"
                  className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-slate-50 dark:bg-[#0e1118] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#2563eb]/40"
                />
              </div>

              <label className="flex items-center gap-2.5 cursor-pointer rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-slate-50 dark:bg-[#0e1118] px-3 py-2.5">
                <input
                  type="checkbox"
                  checked={form.match_my_stack}
                  onChange={(e) => setForm({ ...form, match_my_stack: e.target.checked })}
                  className="rounded border-slate-300 text-[#2563eb] focus:ring-[#2563eb]"
                />
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    Only trigger if alert affects My Stack
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Uses your saved stack tools ({stackItems.length} configured)
                  </p>
                </div>
              </label>

              <div>
                <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                  Delivery Channel
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {(["in_app", "webhook", "email"] as AlertRuleChannel[]).map((ch) => (
                    <button
                      type="button"
                      key={ch}
                      onClick={() => setForm({ ...form, channel: ch })}
                      className={`rounded-lg border px-2.5 py-2 text-xs font-medium transition-colors ${
                        form.channel === ch
                          ? "border-[#2563eb] bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa]"
                          : "border-[#d8e0ea] dark:border-white/[0.10] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.04]"
                      }`}
                    >
                      {ch === "in_app" ? "In-App" : ch === "webhook" ? "Webhook" : "Email"}
                    </button>
                  ))}
                </div>
              </div>

              {form.channel === "webhook" && (
                <div>
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                    Webhook URL (Slack / Discord / JSON)
                  </label>
                  <input
                    type="url"
                    value={form.webhook_url}
                    onChange={(e) => setForm({ ...form, webhook_url: e.target.value })}
                    placeholder="https://discord.com/api/webhooks/..."
                    className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-slate-50 dark:bg-[#0e1118] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#2563eb]/40"
                  />
                  <p className="text-[10px] text-slate-500 mt-1">
                    SSRF-protected: public HTTPS/HTTP endpoints only (private/localhost IPs blocked).
                  </p>
                </div>
              )}

              {form.channel === "email" && (
                <div>
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                    Target Email Address
                  </label>
                  <input
                    type="email"
                    value={form.email_address}
                    onChange={(e) => setForm({ ...form, email_address: e.target.value })}
                    placeholder="analyst@company.com"
                    className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-slate-50 dark:bg-[#0e1118] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#2563eb]/40"
                  />
                  <p className="text-[10px] text-slate-500 mt-1">
                    Matches are queued in your notification digest until SMTP credentials are configured.
                  </p>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setFormOpen(false)}
                  className="rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] px-3.5 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] px-4 py-2 text-xs font-medium text-white transition-colors disabled:opacity-50"
                >
                  {saving ? "Saving..." : editingRule ? "Save Changes" : "Create Rule"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
