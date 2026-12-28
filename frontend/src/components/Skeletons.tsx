export function KpiSkeleton() {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      {[0, 1, 2, 3].map((idx) => (
        <div key={idx} className="soc-panel rounded-xl p-5 animate-pulse">
          <div className="flex items-center justify-between mb-4">
            <div className="h-3.5 w-24 rounded bg-slate-200 dark:bg-slate-700/70" />
            <div className="h-9 w-9 rounded-lg bg-slate-200 dark:bg-slate-700/70" />
          </div>
          <div className="h-8 w-16 rounded bg-slate-200 dark:bg-slate-700/70 mb-2" />
          <div className="h-3 w-32 rounded bg-slate-200 dark:bg-slate-700/50" />
        </div>
      ))}
    </div>
  );
}

export function TableSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="soc-panel rounded-xl overflow-hidden animate-pulse">
      <div className="p-4 border-b border-slate-200 dark:border-slate-800/80 flex items-center justify-between">
        <div className="h-4 w-40 rounded bg-slate-200 dark:bg-slate-700/70" />
        <div className="h-4 w-24 rounded bg-slate-200 dark:bg-slate-700/60" />
      </div>
      <div className="divide-y divide-slate-200 dark:divide-slate-800/70">
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="p-4 flex items-center gap-4">
            <div className="flex-1 space-y-2">
              <div className="h-4 w-3/4 rounded bg-slate-200 dark:bg-slate-700/70" />
              <div className="h-3 w-1/2 rounded bg-slate-200 dark:bg-slate-700/50" />
            </div>
            <div className="h-6 w-20 rounded-md bg-slate-200 dark:bg-slate-700/60" />
            <div className="h-6 w-16 rounded-full bg-slate-200 dark:bg-slate-700/60" />
            <div className="h-6 w-16 rounded bg-slate-200 dark:bg-slate-700/50" />
          </div>
        ))}
      </div>
    </div>
  );
}

export function ChartSkeleton() {
  return (
    <div className="soc-panel rounded-xl p-5 h-[320px] animate-pulse flex flex-col">
      <div className="h-4 w-44 rounded bg-slate-200 dark:bg-slate-700/70 mb-2" />
      <div className="h-3 w-56 rounded bg-slate-200 dark:bg-slate-700/50 mb-6" />
      <div className="flex-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/60" />
    </div>
  );
}
