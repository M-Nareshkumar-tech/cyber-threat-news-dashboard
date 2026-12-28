"""Context-aware threat classification, severity scoring, explainability, and dynamic triage engine."""

from dataclasses import dataclass
import re
from typing import Dict, List, Tuple

TITLE_WEIGHT = 3.5
SUMMARY_WEIGHT = 1.0
BACKGROUND_MULTIPLIER = 0.15

EVENT_OR_EDITORIAL_TITLE_RULES: List[str] = [
    "[virtual event]",
    "virtual event",
    "webinar",
    "register now",
    "join us",
    "podcast",
    "roundtable",
    "conference",
    "summit",
    "keynote",
    "fireside chat",
    "sponsored post",
    "editorial",
    "weekly roundup",
    "newsletter",
    "career",
    "hiring",
    "event announcement",
    "live demo",
    "workshop",
]

# Phrases indicating a sentence is likely discussing historical/background context rather than the active incident.
HISTORICAL_CONTEXT_PATTERNS: List[str] = [
    "helped curb",
    "helped stop",
    "known for",
    "previously",
    "formerly",
    "back in",
    "years ago",
    "similar to",
    "compared to",
    "reminds of",
    "like wannacry",
    "wannacry",
    "notpetya",
    "stuxnet",
    "solarwinds",
    "heartbleed",
    "log4j",
    "conficker",
    "historical",
    "history of",
    "lessons from",
    "in 2016",
    "in 2017",
    "in 2018",
    "in 2019",
    "in 2020",
    "in 2021",
    "in 2022",
    "in 2023",
]

RESEARCH_CONTEXT_PATTERNS: List[str] = [
    "according to new research",
    "according to research",
    "new research",
    "research report",
    "reveals scope",
    "ties to",
    "ecosystem",
    "industry report",
    "survey finds",
    "annual report",
    "study finds",
    "analysis of",
    "deep dive",
    "state of",
    "guide to",
    "best practices",
    "how to",
    "explained:",
    "opinion:",
    "perspective:",
]

CATEGORY_KEYWORDS: Dict[str, List[str]] = {
    "Zero-Day": [
        "zero-day",
        "zero day",
        "0-day",
        "in-the-wild exploit",
        "actively exploited flaw",
        "unpatched flaw",
        "unpatched vulnerability",
        "emergency patch",
    ],
    "Ransomware": [
        "ransomware",
        "lockbit",
        "blackcat",
        "alphv",
        "clop",
        "akira",
        "play ransomware",
        "ransom demand",
        "file-encrypting",
        "extortion gang",
        "double-extortion",
        "ransom",
        "encryptor",
    ],
    "Spyware": [
        "spyware",
        "stalkerware",
        "surveillanceware",
        "surveillance tool",
        "pegasus",
        "predator",
        "intellexa",
        "nso group",
        "mercenary spyware",
        "commercial spyware",
        "darksword",
        "phone surveillance",
    ],
    "Phishing": [
        "phishing",
        "spear-phishing",
        "spearphishing",
        "credential harvesting",
        "business email compromise",
        "bec scam",
        "smishing",
        "vishing",
        "quishing",
        "fake login",
        "malicious email",
        "typosquatting",
        "social engineering",
        "impersonation campaign",
    ],
    "Data Breach": [
        "data breach",
        "data leak",
        "exposed database",
        "stolen records",
        "leaked credentials",
        "exfiltrated",
        "unauthorized access",
        "misconfigured bucket",
        "customer data exposed",
        "records exposed",
        "breached",
    ],
    "Malware": [
        "malware",
        "trojan",
        "infostealer",
        "botnet",
        "backdoor",
        "rootkit",
        "worm",
        "keylogger",
        "wiper",
        "loader",
        "rat",
        "stealer",
        "malicious package",
        "dropper",
        "payload",
    ],
    "CVE": [
        "cve-",
        "cvss",
        "remote code execution",
        "privilege escalation",
        "sql injection",
        "buffer overflow",
        "authentication bypass",
        "security flaw",
        "critical flaw",
        "vulnerability",
        "patch tuesday",
        "xss",
        "ssrf",
        "rce",
        "command injection",
        "deserialization",
        "memory corruption",
        "flaw",
        "bug fix",
    ],
}

HIGH_RISK_INDICATORS: List[str] = [
    "zero-day",
    "zero day",
    "0-day",
    "actively exploited",
    "in the wild",
    "cvss 9.",
    "cvss 10",
    "remote code execution",
    "rce",
    "emergency patch",
    "mass exploitation",
    "unauthenticated",
    "supply chain attack",
    "cisa kev",
    "known exploited",
    "wiper",
    "active attack",
    "active campaign",
    "hit by ransomware",
    "suffers ransomware",
    "ransomware attack",
    "encrypts",
    "millions of records",
]

MEDIUM_RISK_INDICATORS: List[str] = [
    "ransomware",
    "spyware",
    "malware",
    "trojan",
    "infostealer",
    "phishing",
    "botnet",
    "data breach",
    "data leak",
    "privilege escalation",
    "authentication bypass",
    "sql injection",
    "vulnerability",
    "cve-",
    "backdoor",
    "credential",
    "exfiltrated",
    "flaw",
    "exploit",
    "surveillance",
    "breach",
]

SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
CVE_ID_RE = re.compile(r"cve-\d{4}-\d{4,7}", re.IGNORECASE)


@dataclass
class ClassificationResult:
    threat_type: str
    severity: str
    matched_keyword: str
    classification_reason: str
    severity_keyword: str
    severity_reason: str
    recommended_triage: str


def _kw_matches(text_lower: str, kw: str) -> bool:
    if kw.endswith("-") or " " in kw or "." in kw or kw.startswith("["):
        return kw in text_lower
    return re.search(r"\b" + re.escape(kw) + r"\b", text_lower) is not None


def _find_matches(text_lower: str, keywords: List[str]) -> List[str]:
    return [kw for kw in keywords if _kw_matches(text_lower, kw)]


def _is_historical_sentence(sentence_lower: str) -> bool:
    return any(p in sentence_lower for p in HISTORICAL_CONTEXT_PATTERNS)


def _is_research_context(title_lower: str, summary_lower: str) -> bool:
    return any(p in title_lower for p in RESEARCH_CONTEXT_PATTERNS) or any(
        p in summary_lower for p in RESEARCH_CONTEXT_PATTERNS
    )


def _build_triage(threat_type: str, severity: str, is_research: bool) -> str:
    """Return category- and context-specific actionable analyst triage guidance."""
    if threat_type in ("CVE", "Zero-Day"):
        if severity == "High":
            return (
                "Check affected software versions immediately, assess internet-facing exposure, "
                "and apply vendor patches or emergency mitigations as top priority."
            )
        return (
            "Review affected product versions in your asset inventory, verify exposure risk, "
            "and schedule vendor patching within your standard remediation window."
        )

    if threat_type == "Ransomware":
        if is_research:
            return (
                "Review attacker TTPs and extortion notes for threat hunting, confirm immutable "
                "backup readiness, and ensure EDR ransomware detections are current."
            )
        return (
            "Hunt for extracted IOCs across logs, verify endpoint/EDR detections and backup "
            "isolation, and immediately isolate any suspected compromised hosts."
        )

    if threat_type == "Malware":
        if is_research:
            return (
                "Review the published malware indicators and delivery vectors to validate EDR/SIEM "
                "detection coverage across endpoints."
            )
        return (
            "Hunt for IOCs (hashes, domains, IPs), verify endpoint/EDR detections and blocklists, "
            "and isolate any affected hosts for forensic triage."
        )

    if threat_type == "Spyware":
        return (
            "Review mobile and endpoint exposure for high-risk or executive users, confirm OS "
            "security updates are applied, and audit indicator telemetry for surveillance IOCs."
        )

    if threat_type == "Phishing":
        return (
            "Audit email gateway filtering and DMARC/SPF policies, hunt for suspicious SSO sign-ins "
            "or lookalike domains, and reinforce MFA and user phishing reporting."
        )

    if threat_type == "Data Breach":
        return (
            "Confirm whether the impacted vendor or dataset overlaps with internal/customer assets, "
            "rotate any potentially exposed credentials or API tokens, and monitor for follow-on abuse."
        )

    return (
        "Log for situational awareness and analyst context; no immediate patching or incident "
        "response is required."
    )


def classify_threat(title: str, summary: str = "") -> ClassificationResult:
    """
    Context-aware classification based on the primary subject of the headline & non-historical
    summary clauses. Prevents background historical references (e.g., WannaCry mentioned in a
    spyware research piece) from triggering false-positive categories or inflated severity.
    """
    clean_title = (title or "").strip()
    clean_summary = (summary or "").strip()
    title_lower = clean_title.lower()
    summary_lower = clean_summary.lower()

    # 1. Non-threat event, webinar, podcast, or editorial item in headline
    event_hits = _find_matches(title_lower, EVENT_OR_EDITORIAL_TITLE_RULES)
    if event_hits:
        kw = event_hits[0]
        return ClassificationResult(
            threat_type="Informational",
            severity="Low",
            matched_keyword=kw,
            classification_reason=(
                f"Identified as a non-threat industry event or editorial announcement "
                f"(headline indicates \"{kw}\") rather than an active vulnerability or attack."
            ),
            severity_keyword="event/editorial",
            severity_reason=(
                "Rated Low because this is an event, webinar, or general industry news item "
                "with no active exploitability or immediate incident risk."
            ),
            recommended_triage=_build_triage("Informational", "Low", is_research=True),
        )

    # Split summary into active/primary vs. historical/background sentences
    sentences = SENTENCE_SPLIT_RE.split(summary_lower) if summary_lower else []
    primary_summary_sentences: List[str] = []
    discounted_terms: List[str] = []

    for sent in sentences:
        if _is_historical_sentence(sent):
            # Track notable background keywords so the explanation stays transparent
            for cat_kws in CATEGORY_KEYWORDS.values():
                for hit in _find_matches(sent, cat_kws):
                    if hit not in discounted_terms and not _kw_matches(title_lower, hit):
                        discounted_terms.append(hit)
        else:
            primary_summary_sentences.append(sent)

    primary_summary_text = " ".join(primary_summary_sentences)
    is_research = _is_research_context(title_lower, summary_lower)

    # 2. Weighted category scoring (headline dominates primary subject)
    scores: Dict[str, float] = {}
    evidence: Dict[str, Tuple[List[str], List[str]]] = {}  # (title_hits, summary_hits)

    for category, keywords in CATEGORY_KEYWORDS.items():
        t_hits = _find_matches(title_lower, keywords)
        s_primary_hits = _find_matches(primary_summary_text, keywords)
        s_bg_hits = [
            kw for kw in _find_matches(summary_lower, keywords)
            if kw not in s_primary_hits
        ]

        # Score: headline match = 3.5x, active summary = 1.0x, historical/background = 0.15x
        score = (
            len(t_hits) * TITLE_WEIGHT
            + len(s_primary_hits) * SUMMARY_WEIGHT
            + len(s_bg_hits) * SUMMARY_WEIGHT * BACKGROUND_MULTIPLIER
        )

        # Boost exact CVE-YYYY-NNNN identifier
        if category == "CVE":
            title_cves = CVE_ID_RE.findall(title_lower)
            primary_cves = CVE_ID_RE.findall(primary_summary_text)
            if title_cves:
                score += TITLE_WEIGHT
                if title_cves[0].upper() not in t_hits:
                    t_hits.insert(0, title_cves[0].upper())
            elif primary_cves:
                score += SUMMARY_WEIGHT * 1.5
                if primary_cves[0].upper() not in s_primary_hits:
                    s_primary_hits.insert(0, primary_cves[0].upper())

        if score > 0:
            scores[category] = score
            evidence[category] = (t_hits, s_primary_hits)

    # Determine winning primary category
    if not scores:
        return ClassificationResult(
            threat_type="Informational",
            severity="Low",
            matched_keyword="general news",
            classification_reason=(
                "Primary headline and summary focus on general cybersecurity news or commentary "
                "without indicators of an active vulnerability, malware, breach, or attack campaign."
            ),
            severity_keyword="informational",
            severity_reason=(
                "Rated Low because no active exploitability, exposed asset risk, or ongoing "
                "attack indicator was detected in the primary subject."
            ),
            recommended_triage=_build_triage("Informational", "Low", is_research=is_research),
        )

    winner = max(scores, key=lambda c: scores[c])
    win_score = scores[winner]

    # If the ONLY match was a heavily discounted historical background reference (< 0.5)
    if win_score < 0.5:
        bg_note = ", ".join(discounted_terms[:2]) or "historical reference"
        return ClassificationResult(
            threat_type="Informational",
            severity="Low",
            matched_keyword="background context",
            classification_reason=(
                f"Mentions of \"{bg_note}\" appear only as historical or background context — "
                "not as the primary subject — so this item is classified as Informational news."
            ),
            severity_keyword="background only",
            severity_reason=(
                "Rated Low because no active threat indicator appears in the primary headline or lead."
            ),
            recommended_triage=_build_triage("Informational", "Low", is_research=True),
        )

    t_hits, s_hits = evidence[winner]
    primary_kw = (t_hits[0] if t_hits else (s_hits[0] if s_hits else winner.lower()))

    # 3. Context-aware severity scoring (evaluate active risk in headline + non-historical summary)
    active_risk_text = f"{title_lower} {primary_summary_text}".strip()
    high_title_hits = _find_matches(title_lower, HIGH_RISK_INDICATORS)
    high_summary_hits = _find_matches(primary_summary_text, HIGH_RISK_INDICATORS)
    med_hits = _find_matches(active_risk_text, MEDIUM_RISK_INDICATORS)

    # Do not escalate purely research/retrospective pieces to High unless headline explicitly flags active exploitation
    explicit_active_exploit = any(
        term in title_lower
        for term in ("zero-day", "0-day", "actively exploited", "emergency patch", "in the wild", "attack", "rce", "cvss 9.", "cvss 10")
    )

    if high_title_hits and (not is_research or explicit_active_exploit):
        severity = "High"
        severity_keyword = high_title_hits[0]
        severity_reason = (
            f"Rated High because the primary headline indicates urgent active risk "
            f"(\"{severity_keyword}\") with potential exploitation or severe impact."
        )
    elif high_summary_hits and not is_research:
        severity = "High"
        severity_keyword = high_summary_hits[0]
        severity_reason = (
            f"Rated High because the active threat description reports \"{severity_keyword}\", "
            "indicating elevated exploitability or operational impact."
        )
    elif med_hits or is_research or winner in ("Spyware", "Ransomware", "Malware", "Phishing", "Data Breach", "CVE", "Zero-Day"):
        severity = "Medium"
        severity_keyword = med_hits[0] if med_hits else ("research/analysis" if is_research else primary_kw)
        if is_research:
            severity_reason = (
                f"Rated Medium because this is threat research/analysis centered on {winner} "
                "rather than an actively unfolding incident requiring emergency response."
            )
        else:
            severity_reason = (
                f"Rated Medium based on active {winner} subject indicators (\"{severity_keyword}\") "
                "without confirmed mass-exploitation or unauthenticated critical RCE claims in the headline."
            )
    else:
        severity = "Low"
        severity_keyword = "informational"
        severity_reason = (
            "Rated Low because the primary subject appears informational or defensive."
        )

    # Guarantee headline Zero-Day stays High
    if winner == "Zero-Day" and any(k in title_lower for k in ("zero-day", "zero day", "0-day")):
        severity = "High"
        severity_keyword = primary_kw
        severity_reason = (
            f"Rated High because the headline directly reports a zero-day threat (\"{primary_kw}\")."
        )

    # 4. Build accurate, human-readable "Why This Alert Was Flagged" explanation
    signal_parts: List[str] = []
    if t_hits:
        signal_parts.append(f"headline focus ({', '.join(f'\"{k}\"' for k in t_hits[:2])})")
    if s_hits:
        signal_parts.append(f"summary context ({', '.join(f'\"{k}\"' for k in s_hits[:2])})")

    context_label = "threat research/analysis" if is_research else "primary threat subject"
    reason = f"Flagged as {winner} based on {context_label}: {' and '.join(signal_parts)}."

    if discounted_terms:
        sample_bg = ", ".join(f'"{d}"' for d in discounted_terms[:2])
        reason += (
            f" Background/historical mention ({sample_bg}) was discounted so it did not "
            "override the primary category."
        )

    return ClassificationResult(
        threat_type=winner,
        severity=severity,
        matched_keyword=primary_kw,
        classification_reason=reason,
        severity_keyword=severity_keyword,
        severity_reason=severity_reason,
        recommended_triage=_build_triage(winner, severity, is_research=is_research),
    )
