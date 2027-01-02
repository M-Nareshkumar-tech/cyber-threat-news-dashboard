/**
 * Lightweight passive IOC (Indicator of Compromise) extractor.
 * Scans only the alert's public title & summary text to surface CVEs, IPs, domains, and hashes.
 */

export interface ExtractedIocs {
  cves: string[];
  ips: string[];
  hashes: string[];
  domains: string[];
  total: number;
}

const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
const SHA256_RE = /\b[a-fA-F0-9]{64}\b/g;
const MD5_RE = /\b[a-fA-F0-9]{32}\b/g;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|ru|cn|xyz|top|info|biz|co|uk|de|jp|security|dev|app)\b/gi;

const IGNORED_DOMAINS = new Set([
  "bleepingcomputer.com",
  "thehackernews.com",
  "securityweek.com",
  "krebsonsecurity.com",
  "darkreading.com",
  "grahamcluley.com",
  "isc.sans.edu",
  "cisa.gov",
  // Common software/framework names that resemble TLDs in article prose
  "asp.net",
  "vb.net",
  "dot.net",
  "socket.io",
  "node.js",
  "next.js",
  "nuxt.js",
  "react.js",
  "vue.js",
]);

function unique(list: string[]): string[] {
  return Array.from(new Set(list));
}

export function extractIocs(text: string): ExtractedIocs {
  const cves = unique((text.match(CVE_RE) ?? []).map((s) => s.toUpperCase()));
  const ips = unique(text.match(IPV4_RE) ?? []);
  const sha256 = text.match(SHA256_RE) ?? [];
  const md5 = (text.match(MD5_RE) ?? []).filter(
    (h) => !sha256.some((full) => full.includes(h))
  );
  const hashes = unique([...sha256, ...md5]);

  const rawDomains = (text.match(DOMAIN_RE) ?? []).map((d) => d.toLowerCase());
  const domains = unique(
    rawDomains.filter((d) => !IGNORED_DOMAINS.has(d) && !d.endsWith(".xml"))
  ).slice(0, 6);

  return {
    cves,
    ips,
    hashes,
    domains,
    total: cves.length + ips.length + hashes.length + domains.length,
  };
}
