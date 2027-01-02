import { useEffect, useState } from "react";
import { AlertCircle, Eye, EyeOff, KeyRound, Lock, Mail, User, X } from "lucide-react";
import { api, ApiError } from "../services/api";
import type { AuthResponse } from "../types/threat";

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated: (auth: AuthResponse, mode: "login" | "register") => void;
}

export function AuthModal({ open, onClose, onAuthenticated }: AuthModalProps) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (open) setError(null);
  }, [open, mode]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const auth =
        mode === "login"
          ? await api.login(email, password)
          : await api.register(email, username, password);
      onAuthenticated(auth, mode);
      setEmail("");
      setUsername("");
      setPassword("");
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to reach authentication server.");
    } finally {
      setSubmitting(false);
    }
  };

  const inputClass =
    "w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] pl-9 pr-3 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6] transition-colors";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div
        className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm animate-fade-in"
        onClick={onClose}
      />

      <div className="relative z-10 w-full max-w-md rounded-xl border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#12161f] shadow-modal overflow-hidden animate-toast-in">
        {/* Visual Shield Header Banner */}
        <div className="relative h-28 bg-[#0b0d12] overflow-hidden border-b border-[#d8e0ea] dark:border-white/[0.08]">
          <img
            src="/images/auth-shield-banner.jpg"
            alt="ThreatWatch security shield"
            loading="lazy"
            decoding="async"
            className="absolute inset-0 h-full w-full object-cover object-center opacity-85"
          />
          <div
            aria-hidden="true"
            className="absolute inset-0 bg-gradient-to-t from-[#0b0d12]/90 via-[#0b0d12]/45 to-transparent"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="absolute top-3 right-3 z-10 p-1.5 rounded-lg bg-slate-950/50 text-slate-200 hover:bg-slate-900/80 backdrop-blur-sm transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
          <div className="relative z-10 flex h-full flex-col justify-end px-6 pb-3.5">
            <h2 className="font-display text-base font-semibold text-white">
              {mode === "login" ? "Sign in to ThreatWatch" : "Create Analyst Account"}
            </h2>
            <p className="text-[11px] font-mono text-slate-300">
              Private watchlist, alert rules &amp; CTI exports
            </p>
          </div>
        </div>

        {/* Mode Switch */}
        <div className="px-6 pt-5">
          <div className="grid grid-cols-2 rounded-lg bg-[#f5f7fa] dark:bg-[#181d28] p-1 border border-[#d8e0ea] dark:border-white/[0.08]">
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`rounded-md py-1.5 text-xs font-medium transition-colors ${
                mode === "login"
                  ? "bg-white dark:bg-[#0e1118] text-slate-900 dark:text-slate-100 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`rounded-md py-1.5 text-xs font-medium transition-colors ${
                mode === "register"
                  ? "bg-white dark:bg-[#0e1118] text-slate-900 dark:text-slate-100 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              Register
            </button>
          </div>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
              {mode === "login" ? "Email or Username" : "Email Address"}
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type={mode === "login" ? "text" : "email"}
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder={mode === "login" ? "Enter email or username" : "you@example.com"}
                className={inputClass}
              />
            </div>
          </div>

          {mode === "register" && (
            <div className="space-y-1.5">
              <label className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                Username
              </label>
              <div className="relative">
                <User className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  required
                  minLength={2}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Choose a username"
                  className={inputClass}
                />
              </div>
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
              Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type={showPassword ? "text" : "password"}
                required
                minLength={mode === "register" ? 6 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === "register" ? "At least 6 characters" : "Enter password"}
                className="w-full rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] pl-9 pr-10 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6] transition-colors"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                title={showPassword ? "Hide password" : "Show password"}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] disabled:opacity-60 text-white py-2.5 text-sm font-medium transition-colors"
          >
            <KeyRound className="h-4 w-4" />
            {submitting
              ? "Please wait..."
              : mode === "login"
                ? "Sign In"
                : "Create Account"}
          </button>

          <p className="text-center text-[11px] font-mono text-slate-500 dark:text-slate-400">
            Protected with bcrypt + JWT Bearer tokens
          </p>
        </form>
      </div>
    </div>
  );
}
