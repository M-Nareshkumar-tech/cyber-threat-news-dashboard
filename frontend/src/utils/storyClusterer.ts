/**
 * Client-side Multi-Source Story Clustering / Correlation Engine.
 * Groups duplicate or corroborating news items reporting the same CVE or incident
 * across multiple RSS feeds so analysts see one high-confidence story instead of duplicates.
 */

import type { ThreatAlert } from "../types/threat";
import { extractIocs } from "./iocExtractor";

export interface AlertCluster {
  id: string;
  primary: ThreatAlert;
  related: ThreatAlert[];
  sources: string[];
  sharedCves: string[];
  confidence: "Corroborated" | "Multi-Source" | "Single";
}

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
  "has", "have", "had", "not", "but", "into", "over", "after", "about", "new",
  "how", "why", "what", "when", "who", "its", "can", "will", "now", "more",
  "out", "off", "via", "using", "lets", "says", "warns", "report", "reports",
  "security", "cyber", "cybersecurity", "attack", "attacks", "threat", "threats",
  "flaw", "vulnerability", "vulnerabilities", "critical", "high", "urgent",
  "update", "patch", "patches", "fix", "fixes", "hackers", "researchers",
]);

function tokenizeTitle(title: string): Set<string> {
  const words = title
    .toLowerCase()
    .replace(/[^a-z0-9-\s]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 3 && !STOP_WORDS.has(w));
  return new Set(words);
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const token of a) {
    if (b.has(token)) intersection++;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

const SEV_RANK: Record<string, number> = { High: 3, Medium: 2, Low: 1 };

export function clusterAlerts(alerts: ThreatAlert[]): AlertCluster[] {
  const clusters: Array<{
    primary: ThreatAlert;
    members: ThreatAlert[];
    tokens: Set<string>;
    cves: Set<string>;
  }> = [];

  for (const alert of alerts) {
    const tokens = tokenizeTitle(alert.title);
    const alertCves = new Set(extractIocs(`${alert.title} ${alert.summary}`).cves);

    let matchedCluster = null;
    for (const cluster of clusters) {
      // Strong match: shares an exact CVE identifier
      let sharesCve = false;
      for (const cve of alertCves) {
        if (cluster.cves.has(cve)) {
          sharesCve = true;
          break;
        }
      }

      // Secondary match: high title similarity within same threat type
      const sameType = cluster.primary.threat_type === alert.threat_type;
      const sim = sameType ? jaccard(tokens, cluster.tokens) : 0;

      if (sharesCve || sim >= 0.48) {
        matchedCluster = cluster;
        break;
      }
    }

    if (matchedCluster) {
      matchedCluster.members.push(alert);
      alertCves.forEach((c) => matchedCluster!.cves.add(c));
      if ((SEV_RANK[alert.severity] ?? 0) > (SEV_RANK[matchedCluster.primary.severity] ?? 0)) {
        matchedCluster.primary = alert;
      }
    } else {
      clusters.push({
        primary: alert,
        members: [alert],
        tokens,
        cves: alertCves,
      });
    }
  }

  return clusters.map((c) => {
    const sources = Array.from(new Set(c.members.map((m) => m.source)));
    const related = c.members.filter((m) => m.id !== c.primary.id);
    const confidence: AlertCluster["confidence"] =
      sources.length >= 3
        ? "Corroborated"
        : sources.length === 2
          ? "Multi-Source"
          : "Single";

    return {
      id: `cluster-${c.primary.id}`,
      primary: c.primary,
      related,
      sources,
      sharedCves: Array.from(c.cves),
      confidence,
    };
  });
}
