export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        display: ["Space Grotesk", "Plus Jakarta Sans", "system-ui", "sans-serif"],
        sans: ["Plus Jakarta Sans", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
        mono: ["JetBrains Mono", "Fira Code", "ui-monospace", "monospace"],
      },
      colors: {
        // Phase 1: Calm 90/7/3 enterprise color tokens
        soc: {
          // Dark neutral surfaces
          bg: "#0b0d12",
          surface: "#12161f",
          card: "#12161f",
          elevated: "#181d28",
          border: "rgba(255, 255, 255, 0.08)",
          // Light neutral surfaces
          "light-bg": "#edf0f5",
          "light-sidebar": "#f5f7fa",
          "light-card": "#ffffff",
          "light-border": "#d8e0ea",
          // Single structural brand accent (Steel Blue)
          accent: "#3b82f6",
          "accent-light": "#2563eb",
          // Semantic risk tokens (3% reserved strictly for risk)
          high: "#e11d48",
          medium: "#d97706",
          low: "#059669",
          info: "#64748b",
        },
      },
      boxShadow: {
        // Consistent, calm elevation scale
        "card-light": "0 1px 2px rgba(15, 23, 42, 0.05), 0 4px 12px -6px rgba(15, 23, 42, 0.08)",
        "card-dark": "0 1px 0 0 rgba(255, 255, 255, 0.04) inset, 0 8px 24px -16px rgba(0, 0, 0, 0.7)",
        "panel-light": "0 2px 6px rgba(15, 23, 42, 0.05), 0 12px 28px -12px rgba(15, 23, 42, 0.10)",
        "panel-dark": "0 1px 0 0 rgba(255, 255, 255, 0.05) inset, 0 16px 36px -18px rgba(0, 0, 0, 0.8)",
        "modal": "0 24px 60px -16px rgba(0, 0, 0, 0.45)",
      },
      keyframes: {
        "slide-in-right": {
          "0%": { transform: "translateX(100%)", opacity: "0.85" },
          "100%": { transform: "translateX(0)", opacity: "1" },
        },
        "fade-in": {
          "0%": { opacity: "0" },
          "100%": { opacity: "1" },
        },
        "toast-in": {
          "0%": { opacity: "0", transform: "translateY(8px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
      },
      animation: {
        "slide-in-right": "slide-in-right 200ms cubic-bezier(0.16, 1, 0.3, 1)",
        "fade-in": "fade-in 160ms ease-out",
        "toast-in": "toast-in 180ms cubic-bezier(0.16, 1, 0.3, 1)",
      },
    },
  },
  plugins: [],
};
