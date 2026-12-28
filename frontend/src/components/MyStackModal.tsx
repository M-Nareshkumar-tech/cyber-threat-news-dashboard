import { useEffect, useState } from "react";
import { Check, Layers, Plus, X } from "lucide-react";
import { PRESET_STACK_ITEMS } from "../utils/stackMatcher";

interface MyStackModalProps {
  open: boolean;
  onClose: () => void;
  items: string[];
  isSignedIn: boolean;
  onSave: (nextItems: string[]) => Promise<void>;
}

export function MyStackModal({
  open,
  onClose,
  items,
  isSignedIn,
  onSave,
}: MyStackModalProps) {
  const [selected, setSelected] = useState<string[]>(items);
  const [customInput, setCustomInput] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (open) {
      setSelected(items);
      setCustomInput("");
    }
  }, [open, items]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const hasItem = (label: string) =>
    selected.some((i) => i.toLowerCase() === label.toLowerCase());

  const toggleItem = (label: string) => {
    if (hasItem(label)) {
      setSelected((prev) => prev.filter((i) => i.toLowerCase() !== label.toLowerCase()));
    } else {
      setSelected((prev) => [...prev, label]);
    }
  };

  const handleAddCustom = () => {
    const val = customInput.trim();
    if (!val || val.length > 40 || hasItem(val)) {
      setCustomInput("");
      return;
    }
    setSelected((prev) => [...prev, val]);
    setCustomInput("");
  };

  const customItems = selected.filter(
    (item) => !PRESET_STACK_ITEMS.some((p) => p.toLowerCase() === item.toLowerCase())
  );

  const handleSave = async () => {
    setSaving(true);
    try {
      await onSave(selected);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div
        className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm animate-fade-in"
        onClick={onClose}
      />

      <div className="relative z-10 w-full max-w-lg rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] shadow-modal overflow-hidden animate-toast-in">
        {/* Standardized h-16 Header */}
        <div className="h-16 px-6 border-b border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Layers className="h-4 w-4 text-[#2563eb] dark:text-[#60a5fa] shrink-0" />
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                My Stack Exposure Matcher
              </h2>
              <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                {isSignedIn ? "Synced to your analyst account" : "Saved locally in this browser"}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close My Stack modal"
            className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 space-y-5">
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Select the technologies your team or device runs. ThreatWatch highlights matching
            live alerts with an <strong className="text-slate-900 dark:text-slate-100">Affects Your Stack</strong>{" "}
            indicator using strict word-boundary matching.
          </p>

          {/* Preset Tech Chips */}
          <div className="space-y-2">
            <p className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
              Popular Technologies
            </p>
            <div className="flex flex-wrap gap-2">
              {PRESET_STACK_ITEMS.map((tool) => {
                const active = hasItem(tool);
                return (
                  <button
                    key={tool}
                    type="button"
                    onClick={() => toggleItem(tool)}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors ${
                      active
                        ? "bg-[#2563eb] dark:bg-[#3b82f6] text-white border-[#2563eb] dark:border-[#3b82f6]"
                        : "border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] text-slate-700 dark:text-slate-300 hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40"
                    }`}
                  >
                    {active && <Check className="h-3 w-3" />}
                    {tool}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Custom Keywords */}
          <div className="space-y-2">
            <p className="text-[10px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
              Add Custom Vendor or Product
            </p>
            <div className="flex gap-2">
              <input
                type="text"
                value={customInput}
                onChange={(e) => setCustomInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleAddCustom();
                  }
                }}
                placeholder="e.g., Fortinet, Kubernetes, Apache, VMware..."
                className="flex-1 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6]"
              />
              <button
                type="button"
                onClick={handleAddCustom}
                className="inline-flex items-center gap-1 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-[#f5f7fa] dark:bg-[#181d28] hover:border-[#2563eb]/40 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
              >
                <Plus className="h-3.5 w-3.5" />
                Add
              </button>
            </div>

            {customItems.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {customItems.map((item) => (
                  <span
                    key={item}
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] px-2.5 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-200"
                  >
                    {item}
                    <button
                      type="button"
                      onClick={() => toggleItem(item)}
                      aria-label={`Remove ${item}`}
                      className="text-slate-400 hover:text-rose-500 transition-colors"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Standardized Footer */}
        <div className="px-6 py-4 border-t border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#0e1118] flex items-center justify-between gap-3">
          <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {selected.length} selected
          </span>
          <div className="flex items-center gap-2">
            {selected.length > 0 && (
              <button
                type="button"
                onClick={() => setSelected([])}
                className="px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
              >
                Clear all
              </button>
            )}
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] disabled:opacity-60 text-white px-4 py-2 text-xs font-medium transition-colors"
            >
              {saving ? "Saving..." : "Save Stack"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
