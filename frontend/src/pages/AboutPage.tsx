import { Activity, Database, FileDown, Lock, Radar, Sparkles, Tag } from "lucide-react";

const THREAT_TYPES = [
  {
    name: "Ransomware",
    dot: "bg-rose-500",
    desc: "Extortion campaigns, file-encrypting malware, LockBit, Akira, and Play variants.",
  },
  {
    name: "Zero-Day",
    dot: "bg-rose-600",
    desc: "Unpatched vulnerabilities actively exploited in the wild before vendor fixes exist.",
  },
  {
    name: "Spyware",
    dot: "bg-violet-400",
    desc: "Commercial surveillance tools, stalkerware, and targeted spyware ecosystem research.",
  },
  {
    name: "Phishing",
    dot: "bg-amber-500",
    desc: "Spear-phishing, BEC, credential harvesting, quishing, and smishing lures.",
  },
  {
    name: "Malware",
    dot: "bg-indigo-400",
    desc: "Infostealers, trojans, botnets, loaders, wipers, and malicious software packages.",
  },
  {
    name: "CVE",
    dot: "bg-[#3b82f6]",
    desc: "Common Vulnerabilities and Exposures, CVSS scores, RCE, SQLi, and patch advisories.",
  },
  {
    name: "Data Breach",
    dot: "bg-teal-500",
    desc: "Exposed cloud buckets, leaked credentials, exfiltrated records, and unauthorized access.",
  },
  {
    name: "Informational",
    dot: "bg-slate-400",
    desc: "Non-threat events, webinars, podcasts, and general industry cybersecurity news.",
  },
];

const ARCHITECTURE_STEPS = [
  {
    icon: Radar,
    title: "1. Live RSS Ingestion",
    desc: "Fetches 52 official cybersecurity, CERT, and vendor research feeds in parallel with strict HTTP timeouts.",
  },
  {
    icon: Sparkles,
    title: "2. Context-Aware Classifier",
    desc: "Weights headlines above summaries, discounts background history, and generates category-specific analyst triage.",
  },
  {
    icon: Database,
    title: "3. Dual SQLite / PostgreSQL",
    desc: "Deduplicates alerts by SHA-256 hash, persists JWT-isolated bookmarks, and falls back gracefully when offline.",
  },
  {
    icon: FileDown,
    title: "4. Analyst Workflow & Export",
    desc: "Search, filter, IOC exploration, Gemini AI Copilot, Executive Brief Markdown/PDF, and CSV export.",
  },
];

export function AboutPage() {
  return (
    <div className="space-y-6 animate-fade-in">
      {/* Consistent Page Title Header */}
      <div>
        <h2 className="font-display text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          About ThreatWatch
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Architecture, classification taxonomy, and responsible passive OSINT design.
        </p>
      </div>

      {/* Overview Panel with Enterprise Threat Intel Visual */}
      <div className="soc-panel rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        <div className="lg:col-span-7 p-6 flex flex-col justify-center space-y-4">
          <div className="space-y-2">
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Cyber Threat News Dashboard
            </h3>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              Engineered by{" "}
              <strong className="text-slate-900 dark:text-slate-100">Naresh Kumar M</strong>{" "}
              (B.E. Computer Science &amp; Engineering), this platform demonstrates how Security
              Operations Centers (SOCs) aggregate public threat intelligence, normalize advisories
              into context-aware risk signals, and help analysts triage efficiently.
            </p>
          </div>
          <div className="inline-flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] px-3.5 py-2 text-xs self-start">
            <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
              Author
            </span>
            <span className="font-semibold text-slate-900 dark:text-slate-100">Naresh Kumar M</span>
            <span className="text-slate-300 dark:text-white/15">·</span>
            <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
              B.E. CSE
            </span>
            <span className="text-slate-300 dark:text-white/15">·</span>
            <span className="text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1 font-medium">
              <Lock className="h-3 w-3" /> Passive OSINT Only
            </span>
          </div>
        </div>
        <div className="lg:col-span-5 relative min-h-[210px] bg-[#0e1118]">
          <img
            src="/images/about-platform-visual.jpg"
            alt="Global threat intelligence radar globe visualization"
            loading="lazy"
            decoding="async"
            className="absolute inset-0 h-full w-full object-cover"
          />
          <div
            aria-hidden="true"
            className="absolute inset-0 bg-gradient-to-t from-[#0e1118]/70 via-transparent to-transparent lg:bg-gradient-to-r lg:from-[#0e1118]/45 lg:to-transparent"
          />
        </div>
      </div>

      {/* Pipeline */}
      <div className="space-y-3">
        <h3 className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 px-1">
          Intelligence Pipeline
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-5">
          {ARCHITECTURE_STEPS.map(({ icon: Icon, title, desc }) => (
            <div key={title} className="soc-panel rounded-xl p-5 space-y-2.5">
              <Icon className="h-4 w-4 text-slate-500 dark:text-slate-400" />
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {title}
              </h4>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {desc}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Taxonomy */}
      <div className="soc-panel rounded-xl p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Tag className="h-4 w-4 text-slate-500 dark:text-slate-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Classification Taxonomy
          </h3>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
          {THREAT_TYPES.map((t) => (
            <div
              key={t.name}
              className="rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] p-4"
            >
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
                <span className={`h-2 w-2 rounded-full ${t.dot}`} />
                {t.name}
              </span>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {t.desc}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Responsible Design */}
      <div className="soc-panel rounded-xl p-5 flex items-start gap-3">
        <Activity className="h-4 w-4 mt-0.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
        <div className="space-y-1">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Responsible &amp; Safe Design Notice
          </h4>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            This dashboard passively aggregates publicly published cybersecurity RSS feeds or
            local sample JSON data strictly for educational and defensive awareness purposes.
            It does not scan, probe, or interact with any live target systems.
          </p>
        </div>
      </div>
    </div>
  );
}
