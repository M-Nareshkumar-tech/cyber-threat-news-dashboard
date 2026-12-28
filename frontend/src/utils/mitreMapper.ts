import type { ThreatAlert } from "../types/threat";

export interface MitreTechniqueDef {
  id: string;
  name: string;
  shortName: string;
  queryHint: string;
  keywords: RegExp;
  threatTypes?: string[];
}

export interface MitreTacticDef {
  id: string;
  name: string;
  shortName: string;
  techniques: MitreTechniqueDef[];
}

export interface MitreTechniqueCell extends MitreTechniqueDef {
  tacticId: string;
  tacticName: string;
  count: number;
  high: number;
  medium: number;
  low: number;
  alerts: ThreatAlert[];
}

export interface MitreTacticColumn {
  id: string;
  name: string;
  shortName: string;
  totalHits: number;
  cells: MitreTechniqueCell[];
}

export interface MitreMatrixData {
  tactics: MitreTacticColumn[];
  maxCellCount: number;
  coveredTechniques: number;
  totalTechniques: number;
  mappedAlertCount: number;
  highRiskHits: number;
}

export const MITRE_TACTICS: MitreTacticDef[] = [
  {
    id: "TA0043",
    name: "Reconnaissance",
    shortName: "Recon",
    techniques: [
      {
        id: "T1595",
        name: "Active Scanning",
        shortName: "Active Scanning",
        queryHint: "scan",
        keywords: /\b(mass scan|scanning|port scan|network scan|scanner|reconnaissance|probing|internet-wide)\b/i,
      },
      {
        id: "T1592",
        name: "Gather Victim Host Info",
        shortName: "Host Info",
        queryHint: "fingerprint",
        keywords: /\b(fingerprint|enumerate|enumeration|asset discovery|exposed server|shodan|censys)\b/i,
      },
      {
        id: "T1589",
        name: "Gather Victim Identity Info",
        shortName: "Identity Info",
        queryHint: "credential",
        keywords: /\b(credential leak|exposed email|dox|osint|breached password|combo list|stealer log)\b/i,
      },
      {
        id: "T1598",
        name: "Phishing for Information",
        shortName: "Spearphish Recon",
        queryHint: "phishing",
        keywords: /\b(credential harvest|phishing lure|social engineering|impersonat|fake login|spoofed email)\b/i,
        threatTypes: ["Phishing"],
      },
    ],
  },
  {
    id: "TA0001",
    name: "Initial Access",
    shortName: "Initial Access",
    techniques: [
      {
        id: "T1190",
        name: "Exploit Public-Facing App",
        shortName: "Exploit Public App",
        queryHint: "CVE-",
        keywords: /\b(cve-\d{4}-\d+|sql injection|sqli|rce|remote code execution|ssrf|path traversal|auth bypass|public-facing|web shell)\b/i,
        threatTypes: ["CVE", "Zero-Day"],
      },
      {
        id: "T1566",
        name: "Phishing",
        shortName: "Phishing",
        queryHint: "phishing",
        keywords: /\b(phishing|spear-?phishing|smishing|vishing|malicious email|malicious attachment|lure|qr code)\b/i,
        threatTypes: ["Phishing"],
      },
      {
        id: "T1133",
        name: "External Remote Services",
        shortName: "Remote Services",
        queryHint: "VPN",
        keywords: /\b(vpn|rdp|ssh|citrix|fortinet|ivanti|pulse secure|palo alto|sonicwall|cisco asa|remote access)\b/i,
      },
      {
        id: "T1195",
        name: "Supply Chain Compromise",
        shortName: "Supply Chain",
        queryHint: "supply chain",
        keywords: /\b(supply chain|npm|pypi|open-source package|trojanized update|typosquat|malicious package|software update)\b/i,
      },
    ],
  },
  {
    id: "TA0002",
    name: "Execution",
    shortName: "Execution",
    techniques: [
      {
        id: "T1059",
        name: "Command & Scripting",
        shortName: "Scripting",
        queryHint: "PowerShell",
        keywords: /\b(powershell|bash|python script|javascript|vbscript|command injection|shell script|macro)\b/i,
      },
      {
        id: "T1203",
        name: "Exploitation for Client Execution",
        shortName: "Client Exploit",
        queryHint: "zero-day",
        keywords: /\b(browser flaw|chrome zero-day|firefox|safari|webkit|use-after-free|memory corruption|buffer overflow|heap overflow|out-of-bounds)\b/i,
        threatTypes: ["Zero-Day"],
      },
      {
        id: "T1204",
        name: "User Execution",
        shortName: "User Execution",
        queryHint: "malware",
        keywords: /\b(malicious link|trojan|clickfix|fake installer|malvertising|drive-by|zip archive|lnk file)\b/i,
      },
      {
        id: "T1047",
        name: "Windows Management Instrumentation",
        shortName: "WMI / System",
        queryHint: "Windows",
        keywords: /\b(wmi|winrm|living-off-the-land|lotl|windows kernel|msiexec|regsvr32)\b/i,
      },
    ],
  },
  {
    id: "TA0003",
    name: "Persistence",
    shortName: "Persistence",
    techniques: [
      {
        id: "T1505",
        name: "Server Software Component",
        shortName: "Web Shell",
        queryHint: "backdoor",
        keywords: /\b(web shell|webshell|backdoor|rootkit|bootkit|implant|iis module|exchange server)\b/i,
      },
      {
        id: "T1547",
        name: "Boot or Logon Autostart",
        shortName: "Autostart",
        queryHint: "persistence",
        keywords: /\b(persistence|autorun|registry key|startup folder|boot persistence|cron job|systemd)\b/i,
      },
      {
        id: "T1136",
        name: "Create Account",
        shortName: "Create Account",
        queryHint: "account",
        keywords: /\b(rogue account|admin account|unauthorized account|hidden user|domain admin)\b/i,
      },
      {
        id: "T1053",
        name: "Scheduled Task/Job",
        shortName: "Scheduled Task",
        queryHint: "task",
        keywords: /\b(scheduled task|crontab|launchd|daemon)\b/i,
      },
    ],
  },
  {
    id: "TA0004",
    name: "Privilege Escalation",
    shortName: "Priv Escalation",
    techniques: [
      {
        id: "T1068",
        name: "Exploitation for PrivEsc",
        shortName: "PrivEsc Exploit",
        queryHint: "privilege escalation",
        keywords: /\b(privilege escalation|lpe|local privilege|elevation of privilege|eop|root access|sandbox escape|kernel flaw)\b/i,
      },
      {
        id: "T1078",
        name: "Valid Accounts",
        shortName: "Valid Accounts",
        queryHint: "compromised",
        keywords: /\b(stolen credentials|compromised account|session hijacking|token theft|oauth|sso|mfa bypass|valid account)\b/i,
      },
      {
        id: "T1548",
        name: "Abuse Elevation Control",
        shortName: "Elevation Abuse",
        queryHint: "bypass",
        keywords: /\b(uac bypass|sudo|suid|admin bypass|permission bypass)\b/i,
      },
      {
        id: "T1134",
        name: "Access Token Manipulation",
        shortName: "Token Abuse",
        queryHint: "token",
        keywords: /\b(access token|kerberoasting|golden ticket|pass-the-hash|jwt|impersonation)\b/i,
      },
    ],
  },
  {
    id: "TA0005",
    name: "Defense Evasion",
    shortName: "Defense Evasion",
    techniques: [
      {
        id: "T1027",
        name: "Obfuscated Files or Info",
        shortName: "Obfuscation",
        queryHint: "evasion",
        keywords: /\b(obfuscat|polymorphic|packed|encrypted payload|fileless|stealthy|evade detection|steganography)\b/i,
      },
      {
        id: "T1562",
        name: "Impair Defenses",
        shortName: "Impair Defenses",
        queryHint: "EDR",
        keywords: /\b(edr|antivirus|disable defender|byovd|kill switch|security bypass|tamper|firewall bypass)\b/i,
      },
      {
        id: "T1070",
        name: "Indicator Removal",
        shortName: "Log Wiping",
        queryHint: "wiper",
        keywords: /\b(wiper|clear logs|delete logs|timestomp|anti-forensic|self-destruct|cover tracks)\b/i,
      },
      {
        id: "T1218",
        name: "System Binary Proxy",
        shortName: "Signed Binary",
        queryHint: "dll",
        keywords: /\b(dll sideload|rundll32|certutil|mshta|signed driver|lolbin|binary proxy)\b/i,
      },
    ],
  },
  {
    id: "TA0011",
    name: "Collection & C2",
    shortName: "Collection & C2",
    techniques: [
      {
        id: "T1071",
        name: "Application Layer Protocol",
        shortName: "C2 Channel",
        queryHint: "C2",
        keywords: /\b(c2|command-and-control|command and control|botnet|beacon|cobalt strike|dns tunnel|telegram c2)\b/i,
      },
      {
        id: "T1005",
        name: "Data from Local System",
        shortName: "Data Collection",
        queryHint: "spyware",
        keywords: /\b(infostealer|spyware|keylogger|screen capture|surveillance|pegasus|stalkerware|clipboard|steal data)\b/i,
        threatTypes: ["Spyware", "Malware"],
      },
      {
        id: "T1114",
        name: "Email Collection",
        shortName: "Email Collection",
        queryHint: "email",
        keywords: /\b(mailbox|outlook|exchange|email theft|bec|business email compromise|imap|inbox)\b/i,
      },
      {
        id: "T1090",
        name: "Proxy / Tunneling",
        shortName: "Proxy / Tunnel",
        queryHint: "proxy",
        keywords: /\b(residential proxy|reverse proxy|socks5|tor|tunneling|relay|ngrok|cloudflare tunnel)\b/i,
      },
    ],
  },
  {
    id: "TA0040",
    name: "Exfiltration & Impact",
    shortName: "Exfil & Impact",
    techniques: [
      {
        id: "T1486",
        name: "Data Encrypted for Impact",
        shortName: "Ransomware",
        queryHint: "ransomware",
        keywords: /\b(ransomware|encrypt|extortion|lockbit|blackcat|ransom note|double extortion|decryptor|cl0p|akira|qilin)\b/i,
        threatTypes: ["Ransomware"],
      },
      {
        id: "T1567",
        name: "Exfil Over Web Service",
        shortName: "Data Exfiltration",
        queryHint: "breach",
        keywords: /\b(data breach|exfiltrat|stolen data|leaked database|exposed database|data dump|million records|customer data|cloud leak)\b/i,
        threatTypes: ["Data Breach"],
      },
      {
        id: "T1498",
        name: "Network Denial of Service",
        shortName: "DDoS / Outage",
        queryHint: "DDoS",
        keywords: /\b(ddos|denial-of-service|disruption|outage|botnet flood|amplification attack|service unavailable)\b/i,
      },
      {
        id: "T1490",
        name: "Inhibit System Recovery",
        shortName: "Backup Wipe",
        queryHint: "backup",
        keywords: /\b(shadow cop|vssadmin|destroy backup|delete backup|hypervisor|esxi|sabotage)\b/i,
      },
    ],
  },
];

export function buildMitreMatrix(
  alerts: ThreatAlert[],
  highOnly = false
): MitreMatrixData {
  const sourceAlerts = highOnly
    ? alerts.filter((a) => a.severity === "High")
    : alerts;

  const mappedAlertIds = new Set<number>();
  let maxCellCount = 0;
  let coveredTechniques = 0;
  let totalTechniques = 0;
  let highRiskHits = 0;

  const tactics: MitreTacticColumn[] = MITRE_TACTICS.map((tactic) => {
    let totalHits = 0;

    const cells: MitreTechniqueCell[] = tactic.techniques.map((tech) => {
      totalTechniques += 1;
      const matched: ThreatAlert[] = [];
      let high = 0;
      let medium = 0;
      let low = 0;

      for (const alert of sourceAlerts) {
        if (alert.threat_type === "Informational") continue;
        const text = `${alert.title} ${alert.summary} ${alert.matched_keyword}`;
        const matchesKeyword = tech.keywords.test(text);
        if (!matchesKeyword) continue;

        matched.push(alert);
        mappedAlertIds.add(alert.id);
        if (alert.severity === "High") {
          high += 1;
          highRiskHits += 1;
        } else if (alert.severity === "Medium") {
          medium += 1;
        } else {
          low += 1;
        }
      }

      const count = matched.length;
      if (count > 0) coveredTechniques += 1;
      if (count > maxCellCount) maxCellCount = count;
      totalHits += count;

      return {
        ...tech,
        tacticId: tactic.id,
        tacticName: tactic.name,
        count,
        high,
        medium,
        low,
        alerts: matched,
      };
    });

    return {
      id: tactic.id,
      name: tactic.name,
      shortName: tactic.shortName,
      totalHits,
      cells,
    };
  });

  return {
    tactics,
    maxCellCount,
    coveredTechniques,
    totalTechniques,
    mappedAlertCount: mappedAlertIds.size,
    highRiskHits,
  };
}
