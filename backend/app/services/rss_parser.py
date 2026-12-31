"""Public cybersecurity RSS parser with parallel live ingestion and zero-crash offline fallback."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import html
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Tuple

from dateutil import parser as date_parser
import feedparser
import httpx
from sqlalchemy.orm import Session

from ..models import SyncState, ThreatAlert
from .alert_rules import evaluate_rules_for_new_alerts
from .classifier import classify_threat

SAMPLE_DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "sample_threats.json"

PUBLIC_RSS_FEEDS: List[Dict[str, str]] = [
    # News & Advisories
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "SecurityWeek", "url": "https://feeds.feedburner.com/securityweek"},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/"},
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml"},
    {"name": "SANS ISC", "url": "https://isc.sans.edu/rssfeed.xml"},
    {"name": "Graham Cluley", "url": "https://grahamcluley.com/feed/"},
    {"name": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/"},
    {"name": "Infosecurity Magazine", "url": "https://www.infosecurity-magazine.com/rss/news/"},
    {"name": "Schneier on Security", "url": "https://www.schneier.com/feed/atom/"},
    {"name": "CSO Online", "url": "https://www.csoonline.com/feed/"},
    {"name": "GBHackers", "url": "https://gbhackers.com/feed/"},
    {"name": "ZDNet Security", "url": "https://www.zdnet.com/topic/security/rss.xml"},
    {"name": "Security Affairs", "url": "https://securityaffairs.com/feed"},
    # Official Government & National CERT
    {"name": "NCSC UK", "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"},
    {"name": "CERT-EU", "url": "https://cert.europa.eu/publications/security-advisories-rss"},
    {"name": "CERT-Bund Germany", "url": "https://wid.cert-bund.de/content/public/securityAdvisory/rss"},
    {"name": "Canadian Cyber Centre", "url": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"},
    {"name": "JPCERT/CC", "url": "https://blogs.jpcert.or.jp/en/atom.xml"},
    # Trusted Cybersecurity Journalism
    {"name": "The Record", "url": "https://therecord.media/feed"},
    {"name": "CyberScoop", "url": "https://cyberscoop.com/feed/"},
    {"name": "Wired Security", "url": "https://www.wired.com/feed/category/security/latest/rss"},
    {"name": "Ars Technica Security", "url": "https://feeds.arstechnica.com/arstechnica/technology-lab"},
    # Official Cloud, Platform & Big-Tech Security
    {"name": "AWS Security Blog", "url": "https://aws.amazon.com/blogs/security/feed/"},
    {"name": "GitHub Security Blog", "url": "https://github.blog/security/feed/"},
    # Official Vendor Security & Elite Research Labs
    {"name": "Zero Day Initiative", "url": "https://www.zerodayinitiative.com/rss/published/"},
    {"name": "Google Threat Intel", "url": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/"},
    {"name": "Google Project Zero", "url": "https://googleprojectzero.blogspot.com/feeds/posts/default"},
    {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/"},
    {"name": "Cloudflare Security", "url": "https://blog.cloudflare.com/tag/security/rss/"},
    {"name": "Elastic Security Labs", "url": "https://www.elastic.co/security-labs/rss/feed.xml"},
    {"name": "Wiz Research", "url": "https://www.wiz.io/feed/rss.xml"},
    {"name": "Binarly Research", "url": "https://www.binarly.io/blog/rss.xml"},
    {"name": "Trail of Bits", "url": "https://blog.trailofbits.com/feed/"},
    {"name": "Red Canary", "url": "https://redcanary.com/feed/"},
    {"name": "FortiGuard Threat Signal", "url": "https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml"},
    {"name": "Qualys Blog", "url": "https://blog.qualys.com/feed"},
    {"name": "Sysdig Security", "url": "https://sysdig.com/blog/feed/"},
    {"name": "Proofpoint", "url": "https://www.proofpoint.com/us/rss.xml"},
    {"name": "Sekoia Blog", "url": "https://blog.sekoia.io/feed/"},
    {"name": "Cisco Talos", "url": "https://blog.talosintelligence.com/rss/"},
    {"name": "Unit 42", "url": "https://unit42.paloaltonetworks.com/feed/"},
    {"name": "Check Point Research", "url": "https://research.checkpoint.com/feed/"},
    {"name": "SentinelOne Labs", "url": "https://www.sentinelone.com/labs/feed/"},
    {"name": "CrowdStrike Blog", "url": "https://www.crowdstrike.com/blog/feed/"},
    {"name": "Rapid7 Blog", "url": "https://www.rapid7.com/blog/rss/"},
    {"name": "Trend Micro Research", "url": "https://feeds.feedburner.com/TrendMicroSimplySecurity"},
    {"name": "Kaspersky Securelist", "url": "https://securelist.com/feed/"},
    {"name": "ESET WeLiveSecurity", "url": "https://www.welivesecurity.com/en/rss/feed/"},
    {"name": "Malwarebytes Labs", "url": "https://www.malwarebytes.com/blog/feed/index.xml"},
    {"name": "Huntress Blog", "url": "https://www.huntress.com/blog/rss.xml"},
    {"name": "Tenable Blog", "url": "https://www.tenable.com/blog/feed"},
]

REQUEST_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberThreatIntelDashboard/2.0",
    "Accept": "application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
}

TAG_RE = re.compile(r"<[^>]+>")


def _clean_text(raw: str, max_len: int = 850) -> str:
    if not raw:
        return ""
    text = raw
    # Multi-pass unescape to cleanly decode double/triple-escaped RSS HTML entities
    for _ in range(3):
        unescaped = html.unescape(text)
        if unescaped == text:
            break
        text = unescaped
    # Fix malformed double-escaped apostrophe/quote artifacts seen in some RSS feeds
    text = text.replace("&#;x26;#;39;", "'").replace("&#;x27;", "'").replace("&#;39;", "'")
    text = text.replace("&#;x26;#;34;", '"').replace("&#;34;", '"')
    stripped = TAG_RE.sub(" ", text)
    normalized = " ".join(stripped.split())
    if len(normalized) > max_len:
        return normalized[: max_len - 3].rstrip() + "..."
    return normalized


def _make_external_id(source: str, title: str, url: str) -> str:
    seed = f"{source}|{url}|{title}".encode("utf-8", errors="ignore")
    return hashlib.sha256(seed).hexdigest()[:32]


TZINFOS: Dict[str, int] = {
    "UTC": 0,
    "GMT": 0,
    "CET": 3600,
    "CEST": 7200,
    "EST": -18000,
    "EDT": -14400,
    "CST": -21600,
    "CDT": -18000,
    "MST": -25200,
    "MDT": -21600,
    "PST": -28800,
    "PDT": -25200,
}


def _parse_pub_date(entry: Any) -> datetime:
    for field in ("published", "updated", "created"):
        val = getattr(entry, field, None)
        if not val and isinstance(entry, dict):
            val = entry.get(field)
        if val:
            try:
                dt = date_parser.parse(val, tzinfos=TZINFOS)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except (ValueError, TypeError, OverflowError):
                continue
    return datetime.now(timezone.utc)


def load_sample_entries() -> List[Dict[str, Any]]:
    """Load local offline sample threat intelligence JSON dataset."""
    if not SAMPLE_DATA_PATH.exists():
        return []
    with SAMPLE_DATA_PATH.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    now = datetime.now(timezone.utc)
    entries: List[Dict[str, Any]] = []
    for item in data:
        days_ago = int(item.get("days_ago", 0))
        hours_ago = int(item.get("hours_ago", 0))
        pub_dt = now - timedelta(days=days_ago, hours=hours_ago)
        entries.append(
            {
                "title": item["title"],
                "summary": item["summary"],
                "url": item["url"],
                "source": item["source"],
                "published_at": pub_dt,
                "is_sample": True,
            }
        )
    return entries


TRAILING_RSS_DATE_RE = re.compile(
    r",\s*\((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s*[A-Za-z]{3,9}\s+\d{1,2}(?:st|nd|rd|th)?\)\s*$"
)
INLINE_URL_RE = re.compile(r"\s*https?://\S+")


def _clean_title(raw: str, max_len: int = 450) -> str:
    text = _clean_text(raw, max_len=max_len)
    text = TRAILING_RSS_DATE_RE.sub("", text)
    text = INLINE_URL_RE.sub("", text)
    return " ".join(text.split()).rstrip(" ,-")


def _fetch_single_feed(name: str, url: str, max_items: int | None = None) -> Tuple[str, List[Dict[str, Any]]]:
    with httpx.Client(timeout=7.0, follow_redirects=True, headers=REQUEST_HEADERS) as client:
        response = client.get(url)
        response.raise_for_status()
    parsed = feedparser.parse(response.content)
    results: List[Dict[str, Any]] = []
    feed_entries = parsed.entries if max_items is None else parsed.entries[:max_items]
    for entry in feed_entries:
        title = _clean_title(getattr(entry, "title", "") or "", max_len=450)
        if not title:
            continue
        raw_summary = getattr(entry, "summary", "") or getattr(entry, "description", "") or ""
        summary = _clean_text(raw_summary, max_len=950)
        link = getattr(entry, "link", "") or ""
        results.append(
            {
                "title": title,
                "summary": summary or "No summary text provided by this feed — open the original link for full details.",
                "url": link,
                "source": name,
                "published_at": _parse_pub_date(entry),
                "is_sample": False,
            }
        )
    return name, results


def _upsert_entries_with_records(db: Session, entries: List[Dict[str, Any]]) -> Tuple[int, List[ThreatAlert]]:
    """Insert new threat alerts into SQLite while preserving existing bookmarks."""
    inserted_alerts: List[ThreatAlert] = []
    for item in entries:
        ext_id = _make_external_id(item["source"], item["title"], item["url"])
        existing = db.query(ThreatAlert).filter(ThreatAlert.external_id == ext_id).first()
        if existing:
            continue
        classification = classify_threat(item["title"], item["summary"])
        alert = ThreatAlert(
            external_id=ext_id,
            title=item["title"],
            summary=item["summary"],
            url=item["url"],
            source=item["source"],
            threat_type=classification.threat_type,
            severity=classification.severity,
            matched_keyword=classification.matched_keyword,
            classification_reason=classification.classification_reason,
            severity_keyword=classification.severity_keyword,
            severity_reason=classification.severity_reason,
            recommended_triage=classification.recommended_triage,
            is_bookmarked=False,
            is_sample=bool(item.get("is_sample", False)),
            published_at=item["published_at"],
        )
        db.add(alert)
        inserted_alerts.append(alert)
    if inserted_alerts:
        db.commit()
        for a in inserted_alerts:
            db.refresh(a)
    return len(inserted_alerts), inserted_alerts


def _upsert_entries(db: Session, entries: List[Dict[str, Any]]) -> int:
    inserted, _ = _upsert_entries_with_records(db, entries)
    return inserted


def _purge_unbookmarked_samples(db: Session) -> int:
    """Remove local sample rows once real live RSS intelligence is available."""
    deleted = (
        db.query(ThreatAlert)
        .filter(ThreatAlert.is_sample.is_(True), ThreatAlert.is_bookmarked.is_(False))
        .delete(synchronize_session=False)
    )
    if deleted:
        db.commit()
    return deleted


def _update_sync_state(
    db: Session,
    mode: str,
    feeds_attempted: int,
    feeds_succeeded: int,
    total_ingested: int,
    status_message: str,
) -> SyncState:
    state = db.query(SyncState).filter(SyncState.id == 1).first()
    now = datetime.now(timezone.utc)
    if not state:
        state = SyncState(
            id=1,
            mode=mode,
            last_synced_at=now,
            feeds_attempted=feeds_attempted,
            feeds_succeeded=feeds_succeeded,
            total_ingested=total_ingested,
            status_message=status_message,
        )
        db.add(state)
    else:
        state.mode = mode
        state.last_synced_at = now
        state.feeds_attempted = feeds_attempted
        state.feeds_succeeded = feeds_succeeded
        state.total_ingested = total_ingested
        state.status_message = status_message
    db.commit()
    db.refresh(state)
    return state


def seed_sample_if_empty(db: Session) -> int:
    """Seed the database with local offline sample data if empty."""
    count = db.query(ThreatAlert).count()
    if count > 0:
        if not db.query(SyncState).filter(SyncState.id == 1).first():
            _update_sync_state(
                db=db,
                mode="offline_sample",
                feeds_attempted=0,
                feeds_succeeded=0,
                total_ingested=count,
                status_message="Loaded existing threats from SQLite database.",
            )
        return 0
    sample_entries = load_sample_entries()
    inserted = _upsert_entries(db, sample_entries)
    _update_sync_state(
        db=db,
        mode="offline_sample",
        feeds_attempted=0,
        feeds_succeeded=0,
        total_ingested=inserted,
        status_message="Offline Sample Mode active — loaded curated local threat intelligence dataset.",
    )
    return inserted


def sync_feeds(db: Session) -> Tuple[SyncState, int]:
    """
    Fetch public cybersecurity RSS feeds in parallel for fast production ingestion.
    Replaces unbookmarked sample alerts once real live feeds succeed.
    Gracefully falls back to local sample dataset if all feeds fail or time out.
    """
    feeds_attempted = len(PUBLIC_RSS_FEEDS)
    feeds_succeeded = 0
    fetched_entries: List[Dict[str, Any]] = []

    # Cap at 25 latest entries per feed to keep sync fast & prevent massive archive feeds
    # (like 800-item blogs) from bloating SQLite or slowing down the browser UI.
    with ThreadPoolExecutor(max_workers=min(16, len(PUBLIC_RSS_FEEDS))) as executor:
        future_map = {
            executor.submit(_fetch_single_feed, feed["name"], feed["url"], 25): feed["name"]
            for feed in PUBLIC_RSS_FEEDS
        }
        for future in as_completed(future_map):
            try:
                _name, items = future.result()
                if items:
                    fetched_entries.extend(items)
                    feeds_succeeded += 1
            except Exception:
                continue

    if fetched_entries:
        _purge_unbookmarked_samples(db)
        new_count, new_alerts = _upsert_entries_with_records(db, fetched_entries)
        if new_alerts:
            try:
                evaluate_rules_for_new_alerts(db, new_alerts)
            except Exception:
                pass
        total = db.query(ThreatAlert).count()
        state = _update_sync_state(
            db=db,
            mode="live",
            feeds_attempted=feeds_attempted,
            feeds_succeeded=feeds_succeeded,
            total_ingested=total,
            status_message=(
                f"Live Feeds active — synced {feeds_succeeded}/{feeds_attempted} public RSS sources "
                f"({new_count} new alert{'s' if new_count != 1 else ''})."
            ),
        )
        return state, new_count

    # Zero-crash offline fallback only when network is completely unavailable
    sample_entries = load_sample_entries()
    new_count = _upsert_entries(db, sample_entries)
    total = db.query(ThreatAlert).count()
    state = _update_sync_state(
        db=db,
        mode="offline_sample",
        feeds_attempted=feeds_attempted,
        feeds_succeeded=0,
        total_ingested=total,
        status_message="RSS sources unreachable — switched gracefully to Offline Sample Mode.",
    )
    return state, new_count
