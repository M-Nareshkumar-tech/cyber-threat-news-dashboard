import { useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AnalyticsResponse } from "../types/threat";

interface ChartsProps {
  analytics: AnalyticsResponse;
  darkMode: boolean;
}

// Cohesive muted enterprise palette (Slate Blue, Muted Indigo, Steel Teal, Soft Amber, Calm Rose, Cool Gray)
const MUTED_TYPE_COLORS: Record<string, string> = {
  CVE: "#3b82f6",           // Steel Blue
  Malware: "#6366f1",       // Muted Indigo
  "Data Breach": "#0d9488", // Steel Teal
  Phishing: "#d97706",      // Soft Amber
  Ransomware: "#e11d48",    // Calm Rose
  "Zero-Day": "#be123c",    // Deep Rose
  Spyware: "#8b5cf6",       // Muted Violet
  Informational: "#64748b", // Cool Slate
};

const MUTED_SEVERITY_COLORS: Record<string, string> = {
  High: "#e11d48",
  Medium: "#d97706",
  Low: "#059669",
};

const tooltipBoxStyle = (darkMode: boolean) => ({
  backgroundColor: darkMode ? "#12161f" : "#ffffff",
  border: `1px solid ${darkMode ? "rgba(255, 255, 255, 0.1)" : "#d8e0ea"}`,
  borderRadius: "8px",
  color: darkMode ? "#f1f5f9" : "#0f172a",
  fontSize: "12px",
  fontFamily: "JetBrains Mono, ui-monospace, monospace",
  boxShadow: darkMode
    ? "0 12px 28px -8px rgba(0, 0, 0, 0.7)"
    : "0 8px 20px -8px rgba(15, 23, 42, 0.14)",
});

export function ThreatTypeDonutChart({ analytics, darkMode }: ChartsProps) {
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const total = analytics.by_type.reduce((sum, item) => sum + item.value, 0);
  const activeDatum = activeIndex !== null ? analytics.by_type[activeIndex] : null;

  const paletteData = analytics.by_type.map((item) => ({
    ...item,
    color: MUTED_TYPE_COLORS[item.name] ?? "#64748b",
  }));

  return (
    <div className="soc-panel rounded-xl p-6 flex flex-col">
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Threat Type Distribution
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Breakdown across classified categories
          </p>
        </div>
        <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] px-2 py-0.5 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
          {paletteData.length} types
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-[1fr_195px] gap-4 items-center flex-1">
        <div className="relative h-[240px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={paletteData}
                dataKey="value"
                nameKey="name"
                cx="50%"
                cy="50%"
                innerRadius={62}
                outerRadius={90}
                paddingAngle={3}
                cornerRadius={4}
                stroke="none"
                onMouseEnter={(_, idx) => setActiveIndex(idx)}
                onMouseLeave={() => setActiveIndex(null)}
              >
                {paletteData.map((entry, idx) => {
                  const isDimmed = activeIndex !== null && activeIndex !== idx;
                  return (
                    <Cell
                      key={entry.name}
                      fill={entry.color}
                      fillOpacity={isDimmed ? 0.25 : 1}
                      style={{ transition: "fill-opacity 160ms ease" }}
                    />
                  );
                })}
              </Pie>
              <Tooltip
                contentStyle={tooltipBoxStyle(darkMode)}
                itemStyle={{ color: darkMode ? "#e2e8f0" : "#0f172a" }}
              />
            </PieChart>
          </ResponsiveContainer>

          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100 leading-none">
              {activeDatum ? activeDatum.value : total}
            </span>
            <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 mt-1 max-w-[96px] truncate">
              {activeDatum ? activeDatum.name : "Total Alerts"}
            </span>
          </div>
        </div>

        <ul className="space-y-1">
          {paletteData.map((entry, idx) => {
            const isHighlighted = activeIndex === idx;
            const pct = total > 0 ? Math.round((entry.value / total) * 100) : 0;
            return (
              <li
                key={entry.name}
                onMouseEnter={() => setActiveIndex(idx)}
                onMouseLeave={() => setActiveIndex(null)}
                className={`flex items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-xs cursor-pointer transition-colors ${
                  isHighlighted
                    ? "bg-slate-900/[0.05] dark:bg-white/[0.06]"
                    : "hover:bg-slate-900/[0.03] dark:hover:bg-white/[0.03]"
                }`}
              >
                <span className="flex items-center gap-2 min-w-0">
                  <span
                    className="h-2 w-2 rounded-full shrink-0"
                    style={{ backgroundColor: entry.color }}
                  />
                  <span className="font-medium text-slate-700 dark:text-slate-200 truncate">
                    {entry.name}
                  </span>
                </span>
                <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                  {entry.value} <span className="opacity-65">({pct}%)</span>
                </span>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

export function ThreatTrendAreaChart({ analytics, darkMode }: ChartsProps) {
  const gridColor = darkMode ? "rgba(255, 255, 255, 0.06)" : "rgba(15, 23, 42, 0.08)";
  const tickColor = darkMode ? "#94a3b8" : "#475569";

  return (
    <div className="soc-panel rounded-xl p-6 flex flex-col">
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            7-Day Threat Trend
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Daily total alert volume vs. high-risk alerts
          </p>
        </div>
        <span className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#181d28] px-2 py-0.5 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
          7D
        </span>
      </div>
      <div className="h-[250px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={analytics.trend_7d} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
            <defs>
              <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.22} />
                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.01} />
              </linearGradient>
              <linearGradient id="highGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#e11d48" stopOpacity={0.22} />
                <stop offset="95%" stopColor="#e11d48" stopOpacity={0.01} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 4" stroke={gridColor} vertical={false} />
            <XAxis
              dataKey="label"
              tick={{ fill: tickColor, fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: tickColor, fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              contentStyle={tooltipBoxStyle(darkMode)}
              cursor={{ stroke: darkMode ? "rgba(255,255,255,0.14)" : "rgba(15,23,42,0.14)", strokeDasharray: "3 3" }}
            />
            <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: "12px", paddingTop: "8px" }} />
            <Area
              type="monotone"
              dataKey="total"
              name="Total Alerts"
              stroke="#3b82f6"
              strokeWidth={2}
              fillOpacity={1}
              fill="url(#totalGrad)"
              activeDot={{ r: 4, strokeWidth: 2, stroke: darkMode ? "#0b0d12" : "#fff" }}
            />
            <Area
              type="monotone"
              dataKey="high"
              name="High Risk"
              stroke="#e11d48"
              strokeWidth={2}
              fillOpacity={1}
              fill="url(#highGrad)"
              activeDot={{ r: 4, strokeWidth: 2, stroke: darkMode ? "#0b0d12" : "#fff" }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function SeverityBreakdownChart({ analytics, darkMode }: ChartsProps) {
  const gridColor = darkMode ? "rgba(255, 255, 255, 0.06)" : "rgba(15, 23, 42, 0.08)";
  const tickColor = darkMode ? "#94a3b8" : "#475569";

  return (
    <div className="soc-panel rounded-xl p-6 flex flex-col">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Severity Breakdown
        </h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Alert volume grouped by risk level
        </p>
      </div>
      <div className="h-[250px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={analytics.by_severity} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 4" stroke={gridColor} vertical={false} />
            <XAxis
              dataKey="name"
              tick={{ fill: tickColor, fontSize: 12, fontWeight: 500 }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: tickColor, fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              contentStyle={tooltipBoxStyle(darkMode)}
              cursor={{ fill: darkMode ? "rgba(255,255,255,0.04)" : "rgba(15,23,42,0.04)" }}
            />
            <Bar dataKey="value" name="Alerts" radius={[6, 6, 0, 0]} maxBarSize={60}>
              {analytics.by_severity.map((entry) => (
                <Cell key={entry.name} fill={MUTED_SEVERITY_COLORS[entry.name] ?? entry.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function TopSourcesChart({ analytics, darkMode }: ChartsProps) {
  const gridColor = darkMode ? "rgba(255, 255, 255, 0.06)" : "rgba(15, 23, 42, 0.08)";
  const tickColor = darkMode ? "#94a3b8" : "#475569";

  return (
    <div className="soc-panel rounded-xl p-6 flex flex-col">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Top Threat Intelligence Sources
        </h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Alerts ingested per verified RSS feed
        </p>
      </div>
      <div className="h-[250px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={analytics.top_sources}
            layout="vertical"
            margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
          >
            <CartesianGrid strokeDasharray="3 4" stroke={gridColor} horizontal={false} />
            <XAxis
              type="number"
              allowDecimals={false}
              tick={{ fill: tickColor, fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              type="category"
              dataKey="name"
              width={136}
              tick={{ fill: tickColor, fontSize: 11 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              contentStyle={tooltipBoxStyle(darkMode)}
              cursor={{ fill: darkMode ? "rgba(255,255,255,0.04)" : "rgba(15,23,42,0.04)" }}
            />
            <Bar dataKey="value" name="Alerts" fill="#3b82f6" radius={[0, 5, 5, 0]} maxBarSize={20} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
