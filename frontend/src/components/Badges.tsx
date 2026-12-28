const SEVERITY_STYLES: Record<string, string> = {
  High: "bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30",
  Medium: "bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/25",
  Low: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25",
};

const SEVERITY_DOTS: Record<string, string> = {
  High: "bg-rose-500",
  Medium: "bg-amber-500",
  Low: "bg-emerald-500",
};

// Quiet neutral pill badges with a tiny colored dot so Severity always wins visually
const TYPE_DOTS: Record<string, string> = {
  "Zero-Day": "bg-rose-500",
  Ransomware: "bg-rose-400",
  Spyware: "bg-pink-400",
  Phishing: "bg-amber-500",
  Malware: "bg-violet-400",
  CVE: "bg-[#3b82f6]",
  "Data Breach": "bg-teal-500",
  Informational: "bg-slate-400",
};

interface SeverityBadgeProps {
  severity: string;
  reason?: string;
}

export function SeverityBadge({ severity, reason }: SeverityBadgeProps) {
  const style =
    severity === "High"
      ? "bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30"
      : SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.Low;
  const dot = SEVERITY_DOTS[severity] ?? SEVERITY_DOTS.Low;

  return (
    <span
      title={reason || `Severity: ${severity}`}
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${style}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {severity}
    </span>
  );
}

interface ThreatTypeBadgeProps {
  type: string;
  matchedKeyword?: string;
  reason?: string;
}

export function ThreatTypeBadge({ type, matchedKeyword, reason }: ThreatTypeBadgeProps) {
  const dot = TYPE_DOTS[type] ?? "bg-slate-400";
  const tooltip = reason
    ? `${reason}${matchedKeyword ? ` [Keyword: ${matchedKeyword}]` : ""}`
    : `Type: ${type}`;

  return (
    <span
      title={tooltip}
      className="inline-flex items-center gap-1.5 rounded-full border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] px-2.5 py-0.5 text-[11px] font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap"
    >
      <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dot}`} />
      {type}
    </span>
  );
}
