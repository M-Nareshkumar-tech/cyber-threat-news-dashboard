import { useEffect, useMemo, useState } from "react";
import {
  Bookmark,
  Calendar,
  Check,
  Code2,
  Copy,
  ExternalLink,
  Fingerprint,
  Globe,
  Link2,
  ShieldCheck,
  Sparkles,
  Tag,
  Terminal,
  X,
} from "lucide-react";
import { api, ApiError } from "../services/api";
import type { CveEnrichmentResponse, MitreSigmaResponse, ThreatAlert } from "../types/threat";
import { SeverityBadge, ThreatTypeBadge } from "./Badges";
import { extractIocs } from "../utils/iocExtractor";
import { matchAlertToStack } from "../utils/stackMatcher";
import {
  TRIAGE_META,
  type AlertTriageRecord,
  type TriageStatus,
} from "../utils/triageStore";

interface ThreatDrawerProps {
  alert: ThreatAlert | null;
  stackItems?: string[];
  triageRecord?: AlertTriageRecord;
  onUpdateTriage?: (alertId: number, status: TriageStatus, note: string) => void;
  onClose: () => void;
  onToggleBookmark: (id: number) => void;
  onCopied?: (msg: string) => void;
  onAskAi?: (alert: ThreatAlert) => void;
}

export function ThreatDrawer({
  alert,
  stackItems = [],
  triageRecord,
  onUpdateTriage,
  onClose,
  onToggleBookmark,
  onCopied,
  onAskAi,
}: ThreatDrawerProps) {
  const [copied, setCopied] = useState(false);
  const [mitreLoading, setMitreLoading] = useState(false);
  const [mitreResult, setMitreResult] = useState<MitreSigmaResponse | null>(null);
  const [mitreError, setMitreError] = useState<string | null>(null);
  const [copiedBlock, setCopiedBlock] = useState<"sigma" | "kql" | null>(null);
  const [cveData, setCveData] = useState<CveEnrichmentResponse | null>(null);
  const [cveLoading, setCveLoading] = useState(false);
  const [noteDraft, setNoteDraft] = useState("");
  const currentStatus: TriageStatus = triageRecord?.status ?? "new";

  useEffect(() => {
    setNoteDraft(triageRecord?.note ?? "");
  }, [alert?.id, triageRecord?.note]);

  const handleCopyShareLink = async () => {
    if (!alert) return;
    const shareUrl = `${window.location.origin}/?alert=${alert.id}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      onCopied?.("Direct alert permalink copied!");
    } catch {
      onCopied?.("Clipboard permission denied.");
    }
  };

  const iocs = useMemo(
    () => (alert ? extractIocs(`${alert.title} ${alert.summary}`) : null),
    [alert]
  );

  const stackMatches = useMemo(
    () => (alert ? matchAlertToStack(alert, stackItems) : []),
    [alert, stackItems]
  );

  const copyToken = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      onCopied?.(`Copied ${label}: ${value}`);
    } catch {
      onCopied?.("Clipboard permission denied.");
    }
  };

  useEffect(() => {
    setCopied(false);
    setMitreResult(null);
    setMitreError(null);
    setMitreLoading(false);
    setCopiedBlock(null);
    setCveData(null);

    const primaryCve = iocs?.cves?.[0];
    if (!primaryCve) {
      setCveLoading(false);
      return;
    }

    let cancelled = false;
    setCveLoading(true);
    api
      .enrichCve(primaryCve)
      .then((res) => {
        if (!cancelled) setCveData(res);
      })
      .catch(() => {
        if (!cancelled) setCveData(null);
      })
      .finally(() => {
        if (!cancelled) setCveLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [alert?.id, iocs?.cves]);

  const handleGenerateMitreSigma = async () => {
    if (!alert || mitreLoading) return;
    setMitreLoading(true);
    setMitreError(null);
    try {
      const keywords = [alert.matched_keyword, alert.severity_keyword].filter(Boolean);
      const res = await api.mapMitreSigma({
        title: alert.title,
        summary: alert.summary,
        threat_type: alert.threat_type,
        severity: alert.severity,
        matched_keywords: Array.from(new Set(keywords)),
      });
      setMitreResult(res);
    } catch (err) {
      setMitreError(
        err instanceof ApiError
          ? err.message
          : "Unable to generate MITRE & Sigma mapping right now."
      );
    } finally {
      setMitreLoading(false);
    }
  };

  const handleCopyCode = async (kind: "sigma" | "kql", value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedBlock(kind);
      onCopied?.(kind === "sigma" ? "Sigma YAML rule copied." : "KQL query copied.");
      setTimeout(() => setCopiedBlock(null), 1800);
    } catch {
      onCopied?.("Clipboard permission denied.");
    }
  };

  useEffect(() => {
    if (!alert) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [alert, onClose]);

  if (!alert) return null;

  const publishedDate = new Date(alert.published_at).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });

  const handleCopySummary = async () => {
    const shareText = [
      `[${alert.severity.toUpperCase()} | ${alert.threat_type}] ${alert.title}`,
      `Source: ${alert.source} | Published: ${publishedDate}`,
      `Summary: ${alert.summary}`,
      alert.recommended_triage ? `Triage: ${alert.recommended_triage}` : "",
      alert.url ? `Reference: ${alert.url}` : "",
    ]
      .filter(Boolean)
      .join("\n");

    try {
      await navigator.clipboard.writeText(shareText);
      setCopied(true);
      onCopied?.("Alert summary copied to clipboard.");
      setTimeout(() => setCopied(false), 2000);
    } catch {
      onCopied?.("Clipboard permission denied.");
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm animate-fade-in"
        onClick={onClose}
      />

      <div className="relative z-10 w-full max-w-xl h-[100dvh] bg-white dark:bg-[#12161f] border-l border-[#d8e0ea] dark:border-white/[0.08] shadow-modal flex flex-col overflow-hidden animate-slide-in-right">
        {/* Standardized h-16 Header */}
        <div className="h-16 shrink-0 px-6 border-b border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 flex-wrap">
            <SeverityBadge severity={alert.severity} reason={alert.severity_reason} />
            <ThreatTypeBadge
              type={alert.threat_type}
              matchedKeyword={alert.matched_keyword}
              reason={alert.classification_reason}
            />
            {alert.is_sample && (
              <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] px-2 py-0.5 text-[10px] font-mono uppercase text-slate-500 dark:text-slate-400">
                Sample
              </span>
            )}
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={handleCopyShareLink}
              title="Copy direct link to this alert"
              aria-label="Copy direct link"
              className="p-1.5 rounded-lg text-slate-500 hover:text-[#2563eb] dark:hover:text-[#60a5fa] hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
            >
              <Link2 className="h-4 w-4" />
            </button>
            <kbd className="hidden sm:inline-flex rounded border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] px-1.5 py-0.5 text-[10px] font-mono text-slate-500 dark:text-slate-400">
              ESC
            </kbd>
            <button
              onClick={onClose}
              aria-label="Close detail drawer"
              className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          <div>
            {stackMatches.length > 0 && (
              <span className="mb-2 inline-flex items-center gap-1.5 rounded-md border border-blue-500/25 bg-blue-600/10 px-2 py-0.5 text-[11px] font-mono font-medium text-[#2563eb] dark:text-[#60a5fa]">
                Affects Your Stack · {stackMatches.join(", ")}
              </span>
            )}
            <h2 className="font-display text-lg font-semibold leading-snug text-slate-900 dark:text-slate-100">
              {alert.title}
            </h2>
            <div className="flex flex-wrap items-center gap-3 mt-3 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Globe className="h-3.5 w-3.5" />
                {alert.source}
              </span>
              <span className="text-slate-300 dark:text-white/15">·</span>
              <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                <Calendar className="h-3.5 w-3.5" />
                {publishedDate}
              </span>
            </div>
          </div>

          {/* Why This Alert Was Flagged */}
          <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] p-4 space-y-3">
            <p className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
              Why This Alert Was Flagged
            </p>
            <div className="flex flex-wrap gap-1.5">
              <span className="inline-flex items-center gap-1 rounded-md border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#12161f] px-2 py-0.5 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                <Tag className="h-3 w-3 text-slate-400" />
                {alert.matched_keyword}
              </span>
              {alert.severity_keyword && alert.severity_keyword !== alert.matched_keyword && (
                <span className="inline-flex items-center gap-1 rounded-md border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#12161f] px-2 py-0.5 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                  {alert.severity_keyword}
                </span>
              )}
            </div>
            <div className="space-y-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              <p>
                <strong className="text-slate-900 dark:text-slate-100">Type rule:</strong>{" "}
                {alert.classification_reason}
              </p>
              <p>
                <strong className="text-slate-900 dark:text-slate-100">Severity rule:</strong>{" "}
                {alert.severity_reason}
              </p>
            </div>
          </div>

          {/* Summary */}
          <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#151a24] p-4">
            <h3 className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 mb-2">
              Summary
            </h3>
            <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              {alert.summary}
            </p>
          </div>

          {/* Extracted IOCs */}
          {iocs && iocs.total > 0 && (
            <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                  <Fingerprint className="h-3.5 w-3.5" />
                  Extracted IOCs ({iocs.total})
                </span>
                <button
                  type="button"
                  onClick={() =>
                    copyToken(
                      [...iocs.cves, ...iocs.ips, ...iocs.domains, ...iocs.hashes].join(", "),
                      "all IOCs"
                    )
                  }
                  className="text-[11px] font-mono font-medium text-[#2563eb] dark:text-[#60a5fa] hover:underline"
                >
                  Copy all
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {[
                  ...iocs.cves.map((v) => ({ v, label: "CVE" })),
                  ...iocs.ips.map((v) => ({ v, label: "IP" })),
                  ...iocs.domains.map((v) => ({ v, label: "domain" })),
                  ...iocs.hashes.map((v) => ({ v, label: "hash" })),
                ].map(({ v, label }) => (
                  <button
                    key={`${label}-${v}`}
                    type="button"
                    onClick={() => copyToken(v, label)}
                    title={`Click to copy ${label}`}
                    className="rounded-md border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#12161f] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 px-2 py-0.5 text-[11px] font-mono text-slate-700 dark:text-slate-200 transition-colors"
                  >
                    {label === "hash" ? `${v.slice(0, 12)}…` : v}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Dynamic Recommended Analyst Triage */}
          <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#151a24] p-4 flex items-start gap-3">
            <ShieldCheck className="h-4 w-4 mt-0.5 shrink-0 text-slate-500 dark:text-slate-400" />
            <div>
              <h3 className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 mb-1">
                Recommended Analyst Triage
              </h3>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {alert.recommended_triage ||
                  "Log for situational awareness and analyst context; no immediate patching or incident response is required."}
              </p>
            </div>
          </div>

          {/* Analyst Triage Workflow Status & Investigation Notes */}
          {onUpdateTriage && (
            <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                  Analyst Triage Workflow
                </h3>
                {triageRecord?.updatedAt && (
                  <span className="text-[10px] font-mono text-slate-400 dark:text-slate-500">
                    Saved
                  </span>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                {(["new", "investigating", "resolved", "dismissed"] as TriageStatus[]).map(
                  (st) => {
                    const meta = TRIAGE_META[st];
                    const active = currentStatus === st;
                    return (
                      <button
                        key={st}
                        type="button"
                        onClick={() => onUpdateTriage(alert.id, st, noteDraft)}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-2 py-1.5 text-[11px] font-medium transition-colors ${
                          active
                            ? meta.activeClass
                            : "border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
                        }`}
                      >
                        <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
                        {meta.label}
                      </button>
                    );
                  }
                )}
              </div>

              <textarea
                rows={2}
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                onBlur={() => {
                  if (noteDraft !== (triageRecord?.note ?? "")) {
                    onUpdateTriage(alert.id, currentStatus, noteDraft);
                  }
                }}
                placeholder="Add personal analyst notes, ticket ID, or remediation status..."
                className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.10] bg-white dark:bg-[#0e1118] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 resize-none"
              />
            </div>
          )}

          {/* Official CISA KEV & FIRST.org EPSS Live CVE Intelligence */}
          {(cveLoading || cveData) && (
            <div
              className={`rounded-xl border p-4 space-y-3 ${
                cveData?.in_cisa_kev
                  ? "border-rose-500/35 bg-rose-500/[0.06]"
                  : "border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#151a24]"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                    Live CVE Risk Intelligence
                  </span>
                  {cveData && (
                    <span className="rounded bg-slate-100 dark:bg-white/[0.06] px-1.5 py-0.5 text-[10px] font-mono font-semibold text-slate-700 dark:text-slate-200">
                      {cveData.cve_id}
                    </span>
                  )}
                </div>
                {cveData && (
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-mono font-semibold ${
                      cveData.in_cisa_kev
                        ? "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300"
                        : "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                    }`}
                  >
                    {cveData.in_cisa_kev ? "CISA KEV Verified" : "Not in CISA KEV"}
                  </span>
                )}
              </div>

              {cveLoading && (
                <div className="h-10 rounded-lg bg-slate-200/70 dark:bg-white/[0.06] animate-pulse" />
              )}

              {cveData && (
                <div className="space-y-2.5">
                  {/* EPSS Probability Bar */}
                  {cveData.epss_score !== null && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                        <span className="text-slate-500 dark:text-slate-400">
                          EPSS 30-day exploit probability
                        </span>
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {(cveData.epss_score * 100).toFixed(2)}%
                          {cveData.epss_percentile !== null && (
                            <span className="text-slate-400 dark:text-slate-500 font-normal">
                              {" "}({Math.round(cveData.epss_percentile * 100)}th pct)
                            </span>
                          )}
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-white/[0.08] overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all ${
                            cveData.epss_score >= 0.5
                              ? "bg-rose-500"
                              : cveData.epss_score >= 0.1
                                ? "bg-amber-500"
                                : "bg-[#2563eb] dark:bg-[#3b82f6]"
                          }`}
                          style={{ width: `${Math.max(4, Math.min(100, Math.round(cveData.epss_score * 100)))}%` }}
                        />
                      </div>
                    </div>
                  )}

                  {/* KEV Action Details */}
                  {cveData.kev && (
                    <div className="rounded-lg border border-rose-500/20 bg-white/80 dark:bg-[#0e1118]/70 p-3 space-y-1 text-xs">
                      <p className="font-medium text-slate-900 dark:text-slate-100">
                        {cveData.kev.vendor_project} · {cveData.kev.product}
                      </p>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                        {cveData.kev.required_action}
                      </p>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 pt-1 text-[10px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        {cveData.kev.due_date && <span>Due: {cveData.kev.due_date}</span>}
                        <span>Ransomware Use: {cveData.kev.known_ransomware_campaign_use}</span>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* One-Click MITRE ATT&CK + Sigma / KQL Generator */}
          <div className="rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                  Detection Engineering
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
                  Map this alert to MITRE ATT&amp;CK tactics and draft SIEM rules.
                </p>
              </div>
              <button
                type="button"
                onClick={handleGenerateMitreSigma}
                disabled={mitreLoading}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] disabled:opacity-60 text-white px-3 py-1.5 text-xs font-medium transition-colors"
              >
                <Code2 className="h-3.5 w-3.5" />
                {mitreLoading
                  ? "Mapping..."
                  : mitreResult
                    ? "Regenerate"
                    : "Map to MITRE & Sigma"}
              </button>
            </div>

            {mitreError && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                {mitreError}
              </div>
            )}

            {/* Calm Loading Skeleton */}
            {mitreLoading && (
              <div className="space-y-3 animate-pulse">
                <div className="flex gap-2">
                  <div className="h-5 w-28 rounded bg-slate-200 dark:bg-white/10" />
                  <div className="h-5 w-32 rounded bg-slate-200 dark:bg-white/10" />
                </div>
                <div className="h-14 rounded-lg bg-slate-200 dark:bg-white/10" />
                <div className="h-28 rounded-lg bg-slate-200 dark:bg-white/10" />
              </div>
            )}

            {/* Structured Result Cards */}
            {!mitreLoading && mitreResult && (
              <div className="space-y-4">
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400">
                  <span>
                    Engine: {mitreResult.engine === "gemini" ? "Gemini Live" : "Local Template Fallback"}
                  </span>
                </div>

                {/* Tactics */}
                {mitreResult.mitre_tactics.length > 0 && (
                  <div className="space-y-1.5">
                    <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                      MITRE ATT&amp;CK Tactics
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {mitreResult.mitre_tactics.map((t) => (
                        <span
                          key={t.id}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#12161f] px-2 py-0.5 text-[11px] font-mono text-slate-700 dark:text-slate-200"
                        >
                          <span className="text-[#2563eb] dark:text-[#60a5fa] font-semibold">
                            {t.id}
                          </span>
                          <span className="font-sans">{t.name}</span>
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Techniques */}
                <div className="space-y-2">
                  <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                    Techniques
                  </p>
                  <div className="space-y-1.5">
                    {mitreResult.mitre_techniques.map((tech) => (
                      <div
                        key={tech.id}
                        className="rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] p-3 space-y-1"
                      >
                        <div className="flex items-center gap-2 text-xs">
                          <span className="font-mono font-semibold text-[#2563eb] dark:text-[#60a5fa]">
                            {tech.id}
                          </span>
                          <span className="font-medium text-slate-900 dark:text-slate-100">
                            {tech.name}
                          </span>
                        </div>
                        <p className="text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
                          {tech.reason}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Analyst Note */}
                {mitreResult.analyst_note && (
                  <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300 border-l-2 border-[#3b82f6] pl-3">
                    {mitreResult.analyst_note}
                  </p>
                )}

                {/* Draft Sigma Rule (YAML) */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                      <Code2 className="h-3 w-3" />
                      Draft Sigma Rule (YAML)
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyCode("sigma", mitreResult.sigma_rule)}
                      className="inline-flex items-center gap-1 text-[10px] font-mono font-medium text-[#2563eb] dark:text-[#60a5fa] hover:underline"
                    >
                      {copiedBlock === "sigma" ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-500" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> Copy YAML
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#0b0d12] p-3 text-[11px] font-mono leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre">
                    {mitreResult.sigma_rule}
                  </pre>
                </div>

                {/* KQL Hunting Query */}
                {mitreResult.kql_query && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                        <Terminal className="h-3 w-3" />
                        KQL Hunting Idea
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopyCode("kql", mitreResult.kql_query)}
                        className="inline-flex items-center gap-1 text-[10px] font-mono font-medium text-[#2563eb] dark:text-[#60a5fa] hover:underline"
                      >
                        {copiedBlock === "kql" ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-500" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy KQL
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="overflow-x-auto rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#0b0d12] p-3 text-[11px] font-mono leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre">
                      {mitreResult.kql_query}
                    </pre>
                  </div>
                )}

                <p className="text-[11px] italic text-slate-500 dark:text-slate-400">
                  AI-generated detection draft — validate and tune before production SIEM deployment.
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Standardized Footer */}
        <div className="px-6 py-4 border-t border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#0e1118] flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onToggleBookmark(alert.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium border transition-colors ${
                alert.is_bookmarked
                  ? "bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-300"
                  : "bg-white dark:bg-[#181d28] border-[#d8e0ea] dark:border-white/[0.09] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#1f2634]"
              }`}
            >
              <Bookmark className="h-3.5 w-3.5" fill={alert.is_bookmarked ? "currentColor" : "none"} />
              {alert.is_bookmarked ? "Bookmarked" : "Bookmark"}
            </button>

            <button
              type="button"
              onClick={handleCopySummary}
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:bg-slate-100 dark:hover:bg-[#1f2634] text-slate-700 dark:text-slate-200 transition-colors"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "Copied" : "Copy Summary"}
            </button>

            {onAskAi && (
              <button
                type="button"
                onClick={() => onAskAi(alert)}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 text-slate-700 dark:text-slate-200 transition-colors"
              >
                <Sparkles className="h-3.5 w-3.5 text-[#2563eb] dark:text-[#60a5fa]" />
                Ask AI
              </button>
            )}
          </div>

          {alert.url && (
            <a
              href={alert.url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] text-white px-4 py-2 text-xs font-medium transition-colors"
            >
              Read Advisory
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
          )}
        </div>
      </div>
    </div>
  );
}
