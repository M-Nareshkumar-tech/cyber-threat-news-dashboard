/**
 * Word-boundary regex matcher for Personal Tech-Stack Exposure Matching ("My Stack").
 * Prevents false positives such as matching "react" inside "reactive" or "go" inside "google".
 */

import type { ThreatAlert } from "../types/threat";

export const PRESET_STACK_ITEMS: string[] = [
  "Chrome",
  "Windows",
  "Linux",
  "Nginx",
  "Docker",
  "WordPress",
  "Cisco",
  "PostgreSQL",
  "Python",
  "Node.js",
  "React",
  "AWS",
];

const GUEST_STORAGE_KEY = "threatwatch_my_stack";

export function loadGuestStack(): string[] {
  try {
    const raw = localStorage.getItem(GUEST_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v) => typeof v === "string") : [];
  } catch {
    return [];
  }
}

export function saveGuestStack(items: string[]): void {
  try {
    localStorage.setItem(GUEST_STORAGE_KEY, JSON.stringify(items));
  } catch {
    // Ignore storage errors
  }
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildBoundaryRegex(term: string): RegExp {
  const escaped = escapeRegex(term.trim());
  // Use lookarounds so terms containing dots/pluses (e.g. "Node.js", "C++") match cleanly
  return new RegExp(`(?<![a-zA-Z0-9_])${escaped}(?![a-zA-Z0-9_])`, "i");
}

export function matchAlertToStack(alert: ThreatAlert, stackItems: string[]): string[] {
  if (!stackItems.length) return [];
  const haystack = `${alert.title} ${alert.summary}`;
  const matched: string[] = [];
  for (const item of stackItems) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (buildBoundaryRegex(trimmed).test(haystack)) {
      matched.push(trimmed);
    }
  }
  return matched;
}
