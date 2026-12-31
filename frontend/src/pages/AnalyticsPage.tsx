import { useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import type { AnalyticsResponse, ThreatAlert } from "../types/threat";
import {
  SeverityBreakdownChart,
  ThreatTrendAreaChart,
  ThreatTypeDonutChart,
  TopSourcesChart,
} from "../components/Charts";
import { KpiCards } from "../components/KpiCards";
import { ThreatHeatmap } from "../components/ThreatHeatmap";
import { MitreHeatmap } from "../components/MitreHeatmap";
import { SocRadarWidget } from "../components/SocRadarWidget";
import { SourceHealthStrip } from "../components/SourceHealthStrip";
import { TrendingVectors } from "../components/TrendingVectors";

interface AnalyticsPageProps {
  analytics: AnalyticsResponse;
  alerts: ThreatAlert[];
  darkMode: boolean;
  onSelectAlert: (alert: ThreatAlert) => void;
  onDrillDown: (threatType: string, severity: string) => void;
  onSelectSource?: (source: string) => void;
  onSelectKeyword?: (kw: string) => void;
}

export function AnalyticsPage({
  analytics,
  alerts,
  darkMode,
  onSelectAlert,
  onDrillDown,
  onSelectSource,
  onSelectKeyword,
}: AnalyticsPageProps) {
  const [kevSummary, setKevSummary] = useState<{
    available: boolean;
    catalog_version: string;
    total_known_exploited: number;
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .fetchKevSummary()
      .then((res) => {
        if (!cancelled && res.available) setKevSummary(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
        <div>
          <h2 className="font-display text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Analytics &amp; Exploration
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Deep-dive charts, correlation heatmap, live radar scope, source telemetry, and trending vectors.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
          {kevSummary && (
            <span
              title={`Official CISA KEV catalog version ${kevSummary.catalog_version}`}
              className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/[0.07] px-3 py-1 text-[11px] font-mono tabular-nums text-rose-700 dark:text-rose-300"
            >
              <ShieldAlert className="h-3 w-3" />
              {kevSummary.total_known_exploited.toLocaleString()} CISA KEV CVEs
            </span>
          )}
          <span className="inline-flex items-center rounded-full border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#12161f] px-3 py-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
            {analytics.total_threats} alerts
          </span>
        </div>
      </div>

      <KpiCards analytics={analytics} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ThreatTrendAreaChart analytics={analytics} darkMode={darkMode} />
        <ThreatTypeDonutChart analytics={analytics} darkMode={darkMode} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5">
          <SocRadarWidget alerts={alerts} onSelect={onSelectAlert} />
        </div>
        <div className="lg:col-span-7">
          <ThreatHeatmap alerts={alerts} onCellClick={onDrillDown} />
        </div>
      </div>

      {/* Interactive MITRE ATT&CK Heatmap Matrix */}
      <MitreHeatmap
        alerts={alerts}
        onSelectAlert={onSelectAlert}
        onFilterKeyword={(kw) => onSelectKeyword?.(kw)}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SeverityBreakdownChart analytics={analytics} darkMode={darkMode} />
        <TopSourcesChart analytics={analytics} darkMode={darkMode} />
      </div>

      {/* Moved here from Overview for a calm, uncluttered dashboard */}
      <SourceHealthStrip
        alerts={alerts}
        onSelectSource={(source) => onSelectSource?.(source)}
      />

      <TrendingVectors
        alerts={alerts}
        activeKeyword=""
        onSelectKeyword={(kw) => onSelectKeyword?.(kw)}
      />
    </div>
  );
}
