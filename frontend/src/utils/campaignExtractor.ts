import type { ThreatAlert } from "../types/threat";

export type ActorCategory =
  | "Nation-State APT"
  | "Ransomware Group"
  | "Cybercrime / Extortion"
  | "Malware / Stealer";

export interface ActorDefinition {
  id: string;
  name: string;
  aliases?: string[];
  category: ActorCategory;
  origin?: string;
  description: string;
  pattern: RegExp;
}

export interface CampaignDossier {
  actor: ActorDefinition;
  alerts: ThreatAlert[];
  totalAlerts: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  sources: string[];
  cves: string[];
  threatTypes: string[];
  latestAt: string;
  confidenceScore: number; // 0-100 based on multi-source corroboration + severity
  activityStatus: "Active Today" | "Recent 7d" | "Monitored";
}

const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

export const KNOWN_ACTORS: ActorDefinition[] = [
  // Ransomware Groups
  {
    id: "lockbit",
    name: "LockBit",
    aliases: ["LockBit 3.0", "LockBit Black"],
    category: "Ransomware Group",
    description: "Prolific Ransomware-as-a-Service (RaaS) syndicate targeting global enterprise and critical infrastructure.",
    pattern: /\blockbit\b/i,
  },
  {
    id: "akira",
    name: "Akira",
    category: "Ransomware Group",
    description: "Double-extortion ransomware crew known for exploiting VPN appliances and targeting ESXi hypervisors.",
    pattern: /\bakira\s+ransomware|\bransomware\b.*\bakira\b|\bakira\s+(group|gang|extortion)\b/i,
  },
  {
    id: "cl0p",
    name: "Cl0p",
    aliases: ["Clop", "TA505"],
    category: "Ransomware Group",
    description: "Financially motivated extortion group specializing in zero-day exploitation of managed file transfer apps.",
    pattern: /\bcl0p\b|\bclop\s+ransomware\b/i,
  },
  {
    id: "qilin",
    name: "Qilin",
    aliases: ["Agenda"],
    category: "Ransomware Group",
    description: "Rust/Go-based RaaS operation targeting healthcare, manufacturing, and technology firms.",
    pattern: /\bqilin\b/i,
  },
  {
    id: "blackcat",
    name: "BlackCat / ALPHV",
    aliases: ["ALPHV", "Noberus"],
    category: "Ransomware Group",
    description: "Sophisticated Rust-based ransomware ecosystem linked to major healthcare and enterprise disruptions.",
    pattern: /\bblackcat\b|\balphv\b/i,
  },
  {
    id: "ransomhub",
    name: "RansomHub",
    category: "Ransomware Group",
    description: "Fast-growing RaaS platform recruiting affiliates from disrupted ransomware syndicates.",
    pattern: /\bransomhub\b/i,
  },
  {
    id: "play-ransomware",
    name: "Play Ransomware",
    aliases: ["PlayCrypt"],
    category: "Ransomware Group",
    description: "Double-extortion ransomware operator abusing exposed RDP and known public-facing vulnerabilities.",
    pattern: /\bplay\s+ransomware\b|\bplaycrypt\b/i,
  },
  // Nation-State APTs
  {
    id: "lazarus",
    name: "Lazarus Group",
    aliases: ["APT38", "Hidden Cobra"],
    category: "Nation-State APT",
    origin: "DPRK",
    description: "State-sponsored threat actor targeting cryptocurrency exchanges, defense contractors, and financial institutions.",
    pattern: /\blazarus\b|\bapt38\b|\bhidden cobra\b/i,
  },
  {
    id: "apt28",
    name: "APT28 / Fancy Bear",
    aliases: ["Forest Blizzard", "Sofacy"],
    category: "Nation-State APT",
    origin: "RU",
    description: "Long-running espionage group utilizing credential phishing, zero-days, and custom network implants.",
    pattern: /\bapt28\b|\bfancy bear\b|\bforest blizzard\b|\bsofacy\b/i,
  },
  {
    id: "apt29",
    name: "APT29 / Cozy Bear",
    aliases: ["Midnight Blizzard", "Nobelium"],
    category: "Nation-State APT",
    origin: "RU",
    description: "Advanced espionage actor focused on cloud identity abuse, OAuth/SSO compromise, and supply chain intrusions.",
    pattern: /\bapt29\b|\bcozy bear\b|\bmidnight blizzard\b|\bnobelium\b/i,
  },
  {
    id: "volt-typhoon",
    name: "Volt Typhoon",
    aliases: ["Bronze Silhouette"],
    category: "Nation-State APT",
    origin: "CN",
    description: "Living-off-the-land (LOTL) espionage actor targeting critical infrastructure and edge network appliances.",
    pattern: /\bvolt typhoon\b/i,
  },
  {
    id: "salt-typhoon",
    name: "Salt Typhoon",
    category: "Nation-State APT",
    origin: "CN",
    description: "Telecom-focused intrusion actor conducting long-term network persistence and lawful-intercept espionage.",
    pattern: /\bsalt typhoon\b/i,
  },
  {
    id: "apt41",
    name: "APT41",
    aliases: ["Winnti", "Brass Typhoon"],
    category: "Nation-State APT",
    origin: "CN",
    description: "Dual-mandate threat group blending state espionage with financially motivated supply-chain compromises.",
    pattern: /\bapt41\b|\bwinnti\b/i,
  },
  {
    id: "sandworm",
    name: "Sandworm",
    aliases: ["Seashell Blizzard", "APT44"],
    category: "Nation-State APT",
    origin: "RU",
    description: "Destructive wiper and critical-infrastructure cyber operations group.",
    pattern: /\bsandworm\b|\bapt44\b|\bseashell blizzard\b/i,
  },
  {
    id: "kimsuky",
    name: "Kimsuky",
    aliases: ["Emerald Sleet"],
    category: "Nation-State APT",
    origin: "DPRK",
    description: "Spear-phishing espionage group targeting policy analysts, researchers, and government personnel.",
    pattern: /\bkimsuky\b|\bemerald sleet\b/i,
  },
  // Cybercrime / Extortion
  {
    id: "scattered-spider",
    name: "Scattered Spider",
    aliases: ["UNC3944", "Octo Tempest"],
    category: "Cybercrime / Extortion",
    description: "Social engineering and vishing collective known for SIM-swapping and identity-provider takeovers.",
    pattern: /\bscattered spider\b|\bunc3944\b|\bocto tempest\b/i,
  },
  {
    id: "shinyhunters",
    name: "ShinyHunters",
    category: "Cybercrime / Extortion",
    description: "Cloud database extortion and data-breach broker group targeting SaaS and enterprise environments.",
    pattern: /\bshinyhunters\b/i,
  },
  {
    id: "fin7",
    name: "FIN7",
    aliases: ["Carbanak"],
    category: "Cybercrime / Extortion",
    description: "Financially motivated cybercrime syndicate deploying custom backdoors and ransomware payloads.",
    pattern: /\bfin7\b|\bcarbanak\b/i,
  },
  // Malware / Stealer Families
  {
    id: "lumma",
    name: "Lumma Stealer",
    category: "Malware / Stealer",
    description: "Widespread C-based infostealer distributed via ClickFix lures, malvertising, and fake software updates.",
    pattern: /\blumma\b/i,
  },
  {
    id: "cobalt-strike",
    name: "Cobalt Strike",
    category: "Malware / Stealer",
    description: "Adversary simulation framework frequently abused by threat actors as post-exploitation C2 beacons.",
    pattern: /\bcobalt strike\b/i,
  },
  {
    id: "pegasus",
    name: "Pegasus / Commercial Spyware",
    aliases: ["NSO Group", "Predator"],
    category: "Malware / Stealer",
    description: "Zero-click commercial mobile spyware targeting high-risk individuals, journalists, and officials.",
    pattern: /\bpegasus\b|\bnso group\b|\bpredator spyware\b|\bgraphite spyware\b/i,
  },
  {
    id: "mirai",
    name: "Mirai Botnet",
    category: "Malware / Stealer",
    description: "IoT botnet family hijacking routers and cameras for large-scale DDoS amplification attacks.",
    pattern: /\bmirai\b/i,
  },
  {
    id: "qakbot",
    name: "QakBot / Qbot",
    category: "Malware / Stealer",
    description: "Modular banking trojan and malware loader used for initial access into corporate networks.",
    pattern: /\bqakbot\b|\bqbot\b/i,
  },
];

export function extractCampaigns(alerts: ThreatAlert[]): CampaignDossier[] {
  const nowMs = Date.now();
  const dossiers: CampaignDossier[] = [];

  for (const actor of KNOWN_ACTORS) {
    const matched: ThreatAlert[] = [];
    const sourceSet = new Set<string>();
    const cveSet = new Set<string>();
    const typeSet = new Set<string>();
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;
    let latestMs = 0;
    let latestAt = "";

    for (const alert of alerts) {
      const text = `${alert.title} ${alert.summary} ${alert.matched_keyword}`;
      if (!actor.pattern.test(text)) continue;

      matched.push(alert);
      sourceSet.add(alert.source);
      typeSet.add(alert.threat_type);

      if (alert.severity === "High") highCount += 1;
      else if (alert.severity === "Medium") mediumCount += 1;
      else lowCount += 1;

      const cveHits = text.match(CVE_RE);
      if (cveHits) {
        for (const c of cveHits) cveSet.add(c.toUpperCase());
      }

      const t = new Date(alert.published_at).getTime();
      if (!Number.isNaN(t) && t > latestMs) {
        latestMs = t;
        latestAt = alert.published_at;
      }
    }

    if (matched.length === 0) continue;

    matched.sort(
      (a, b) => new Date(b.published_at).getTime() - new Date(a.published_at).getTime()
    );

    const ageHours = latestMs ? (nowMs - latestMs) / 3600000 : 9999;
    const activityStatus: CampaignDossier["activityStatus"] =
      ageHours <= 24 ? "Active Today" : ageHours <= 168 ? "Recent 7d" : "Monitored";

    const confidenceScore = Math.min(
      99,
      Math.round(
        35 +
          Math.min(30, sourceSet.size * 12) +
          Math.min(20, matched.length * 4) +
          (highCount > 0 ? 14 : mediumCount > 0 ? 7 : 0)
      )
    );

    dossiers.push({
      actor,
      alerts: matched,
      totalAlerts: matched.length,
      highCount,
      mediumCount,
      lowCount,
      sources: Array.from(sourceSet),
      cves: Array.from(cveSet).slice(0, 6),
      threatTypes: Array.from(typeSet),
      latestAt,
      confidenceScore,
      activityStatus,
    });
  }

  return dossiers.sort((a, b) => {
    if (b.highCount !== a.highCount) return b.highCount - a.highCount;
    if (b.totalAlerts !== a.totalAlerts) return b.totalAlerts - a.totalAlerts;
    return b.confidenceScore - a.confidenceScore;
  });
}
