"""Official CISA KEV (Known Exploited Vulnerabilities) & FIRST.org EPSS enrichment service.

Strictly passive, public, zero-key government/community feeds with in-memory TTL caching
and zero-crash offline resilience.
"""

from datetime import datetime, timezone
import re
import threading
import time
from typing import Any, Dict, List, Optional

import httpx

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_STRICT_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

KEV_TTL_SECONDS = 6 * 3600  # 6 hours
EPSS_TTL_SECONDS = 3 * 3600  # 3 hours

_lock = threading.Lock()
_kev_cache: Dict[str, Any] = {
    "fetched_at": 0.0,
    "catalog_version": "",
    "date_released": "",
    "count": 0,
    "by_cve": {},  # CVE-ID -> dict
    "available": False,
}
_epss_cache: Dict[str, Dict[str, Any]] = {}  # CVE-ID -> {"fetched_at": float, "data": dict}


def _fetch_kev_catalog(force: bool = False) -> Dict[str, Any]:
    now = time.time()
    with _lock:
        if (
            not force
            and _kev_cache["available"]
            and (now - _kev_cache["fetched_at"]) < KEV_TTL_SECONDS
        ):
            return _kev_cache

    try:
        with httpx.Client(timeout=8.0, follow_redirects=True) as client:
            resp = client.get(
                CISA_KEV_URL,
                headers={"User-Agent": "ThreatWatch-SOC-Platform/3.0"},
            )
            resp.raise_for_status()
            payload = resp.json()

        vulns = payload.get("vulnerabilities", [])
        by_cve: Dict[str, Dict[str, Any]] = {}
        for v in vulns:
            cve_id = str(v.get("cveID", "")).strip().upper()
            if not cve_id:
                continue
            by_cve[cve_id] = {
                "cve_id": cve_id,
                "vendor_project": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "vulnerability_name": v.get("vulnerabilityName", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "short_description": v.get("shortDescription", ""),
                "required_action": v.get("requiredAction", ""),
                "known_ransomware_campaign_use": v.get(
                    "knownRansomwareCampaignUse", "Unknown"
                ),
            }

        with _lock:
            _kev_cache.update(
                {
                    "fetched_at": now,
                    "catalog_version": payload.get("catalogVersion", ""),
                    "date_released": payload.get("dateReleased", ""),
                    "count": len(by_cve),
                    "by_cve": by_cve,
                    "available": True,
                }
            )
    except Exception:
        # Graceful offline fallback — keep any stale cache if present
        pass

    with _lock:
        return _kev_cache


def _fetch_epss(cve_id: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _lock:
        cached = _epss_cache.get(cve_id)
        if cached and (now - cached["fetched_at"]) < EPSS_TTL_SECONDS:
            return cached["data"]

    try:
        with httpx.Client(timeout=6.0, follow_redirects=True) as client:
            resp = client.get(
                FIRST_EPSS_URL,
                params={"cve": cve_id},
                headers={"User-Agent": "ThreatWatch-SOC-Platform/3.0"},
            )
            resp.raise_for_status()
            payload = resp.json()

        rows = payload.get("data") or []
        if not rows:
            return None
        row = rows[0]
        result = {
            "epss": float(row.get("epss", 0.0)),
            "percentile": float(row.get("percentile", 0.0)),
            "date": row.get("date", ""),
        }
        with _lock:
            _epss_cache[cve_id] = {"fetched_at": now, "data": result}
        return result
    except Exception:
        return None


def get_kev_summary() -> Dict[str, Any]:
    cache = _fetch_kev_catalog()
    return {
        "available": bool(cache["available"]),
        "catalog_version": cache["catalog_version"],
        "date_released": cache["date_released"],
        "total_known_exploited": cache["count"],
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def enrich_cve(raw_cve: str) -> Dict[str, Any]:
    cve_id = (raw_cve or "").strip().upper()
    if not CVE_STRICT_RE.match(cve_id):
        raise ValueError("Invalid CVE identifier format. Expected CVE-YYYY-NNNN.")

    kev_cache = _fetch_kev_catalog()
    kev_entry = kev_cache["by_cve"].get(cve_id)
    epss_data = _fetch_epss(cve_id)

    return {
        "cve_id": cve_id,
        "in_cisa_kev": kev_entry is not None,
        "kev_catalog_available": bool(kev_cache["available"]),
        "kev": kev_entry,
        "epss_score": epss_data["epss"] if epss_data else None,
        "epss_percentile": epss_data["percentile"] if epss_data else None,
        "epss_date": epss_data["date"] if epss_data else None,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def match_kev_ids(cve_ids: List[str]) -> Dict[str, Any]:
    cache = _fetch_kev_catalog()
    matched = []
    for raw in cve_ids:
        cid = (raw or "").strip().upper()
        if CVE_STRICT_RE.match(cid) and cid in cache["by_cve"]:
            matched.append(cid)
    return {
        "available": bool(cache["available"]),
        "matched_kev_ids": sorted(set(matched)),
    }
