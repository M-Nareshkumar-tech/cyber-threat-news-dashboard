import csv
from datetime import datetime, timezone
import io
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..config import EXPORT_RATE_LIMIT
from ..database import get_db
from ..limiter import limiter
from ..models import ThreatAlert, User, UserBookmark
from ..security import get_optional_user

router = APIRouter(prefix="/api/export", tags=["export"])

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
STIX_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def _stix_id(sdo_type: str, seed: str) -> str:
    return f"{sdo_type}--{uuid.uuid5(STIX_NAMESPACE, f'{sdo_type}:{seed}')}"


def _stix_timestamp(dt: Optional[datetime]) -> str:
    value = dt if dt else datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _query_filtered_alerts(
    db: Session,
    current_user: Optional[User],
    q: Optional[str],
    severity: Optional[str],
    threat_type: Optional[str],
    source: Optional[str],
    bookmarked_only: bool,
) -> Tuple[List[ThreatAlert], Set[int]]:
    bookmarked_ids: Set[int] = set()
    if current_user:
        rows = db.query(UserBookmark.threat_id).filter(UserBookmark.user_id == current_user.id).all()
        bookmarked_ids = {r[0] for r in rows}

    query = db.query(ThreatAlert)

    if q and q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            or_(
                ThreatAlert.title.ilike(pattern),
                ThreatAlert.summary.ilike(pattern),
                ThreatAlert.source.ilike(pattern),
                ThreatAlert.matched_keyword.ilike(pattern),
            )
        )
    if severity and severity.lower() != "all":
        query = query.filter(ThreatAlert.severity.ilike(severity))
    if threat_type and threat_type.lower() != "all":
        query = query.filter(ThreatAlert.threat_type.ilike(threat_type))
    if source and source.lower() != "all":
        query = query.filter(ThreatAlert.source == source)

    if bookmarked_only:
        alerts = (
            query.filter(ThreatAlert.id.in_(bookmarked_ids))
            .order_by(ThreatAlert.published_at.desc())
            .all()
            if (current_user and bookmarked_ids)
            else []
        )
    else:
        alerts = query.order_by(ThreatAlert.published_at.desc()).all()

    return alerts, bookmarked_ids


def _safe_csv_cell(value: str) -> str:
    """Neutralize CSV formula injection characters for Excel/Sheets safety."""
    text = str(value or "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@router.get("/csv")
@limiter.limit(EXPORT_RATE_LIMIT)
def export_csv(
    request: Request,
    q: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    threat_type: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    bookmarked_only: bool = Query(default=False),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    bookmarked_ids: Set[int] = set()
    if current_user:
        rows = db.query(UserBookmark.threat_id).filter(UserBookmark.user_id == current_user.id).all()
        bookmarked_ids = {r[0] for r in rows}

    query = db.query(ThreatAlert)

    if q and q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            or_(
                ThreatAlert.title.ilike(pattern),
                ThreatAlert.summary.ilike(pattern),
                ThreatAlert.source.ilike(pattern),
                ThreatAlert.matched_keyword.ilike(pattern),
            )
        )
    if severity and severity.lower() != "all":
        query = query.filter(ThreatAlert.severity.ilike(severity))
    if threat_type and threat_type.lower() != "all":
        query = query.filter(ThreatAlert.threat_type.ilike(threat_type))
    if source and source.lower() != "all":
        query = query.filter(ThreatAlert.source == source)

    if bookmarked_only:
        alerts = (
            query.filter(ThreatAlert.id.in_(bookmarked_ids))
            .order_by(ThreatAlert.published_at.desc())
            .all()
            if (current_user and bookmarked_ids)
            else []
        )
    else:
        alerts = query.order_by(ThreatAlert.published_at.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "ID",
            "Title",
            "Threat Type",
            "Severity",
            "Source",
            "Published At (UTC)",
            "Matched Keyword",
            "Classification Reason",
            "Severity Reason",
            "Recommended Analyst Triage",
            "Bookmarked",
            "Data Mode",
            "URL",
            "Summary",
        ]
    )

    for a in alerts:
        pub = a.published_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if a.published_at else ""
        writer.writerow(
            [
                a.id,
                _safe_csv_cell(a.title),
                _safe_csv_cell(a.threat_type),
                _safe_csv_cell(a.severity),
                _safe_csv_cell(a.source),
                pub,
                _safe_csv_cell(a.matched_keyword),
                _safe_csv_cell(a.classification_reason),
                _safe_csv_cell(a.severity_reason),
                _safe_csv_cell(a.recommended_triage),
                "Yes" if a.id in bookmarked_ids else "No",
                "Sample" if a.is_sample else "Live RSS",
                _safe_csv_cell(a.url),
                _safe_csv_cell(a.summary),
            ]
        )

    output.seek(0)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    filename = f"cyber_threat_brief_{stamp}.csv"

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/stix")
@limiter.limit(EXPORT_RATE_LIMIT)
def export_stix_bundle(
    request: Request,
    q: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    threat_type: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    bookmarked_only: bool = Query(default=False),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """Export filtered threat intelligence as an OASIS STIX 2.1 JSON Bundle."""
    alerts, bookmarked_ids = _query_filtered_alerts(
        db=db,
        current_user=current_user,
        q=q,
        severity=severity,
        threat_type=threat_type,
        source=source,
        bookmarked_only=bookmarked_only,
    )

    now_ts = _stix_timestamp(datetime.now(timezone.utc))
    producer_id = _stix_id("identity", "threatwatch-soc-platform-naresh-kumar-m")
    objects: List[Dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": producer_id,
            "created": now_ts,
            "modified": now_ts,
            "name": "ThreatWatch SOC Platform",
            "description": "Public cybersecurity threat intelligence aggregator built by Naresh Kumar M.",
            "identity_class": "organization",
        }
    ]

    seen_vulns: Dict[str, str] = {}

    for alert in alerts:
        pub_ts = _stix_timestamp(alert.published_at)
        text_blob = f"{alert.title or ''} {alert.summary or ''}"
        cves = sorted({m.upper() for m in CVE_RE.findall(text_blob)})
        object_refs: List[str] = []

        for cve in cves:
            if cve not in seen_vulns:
                vuln_id = _stix_id("vulnerability", cve)
                seen_vulns[cve] = vuln_id
                objects.append(
                    {
                        "type": "vulnerability",
                        "spec_version": "2.1",
                        "id": vuln_id,
                        "created_by_ref": producer_id,
                        "created": pub_ts,
                        "modified": pub_ts,
                        "name": cve,
                        "external_references": [
                            {
                                "source_name": "cve",
                                "external_id": cve,
                                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                            }
                        ],
                    }
                )
            object_refs.append(seen_vulns[cve])

        report_id = _stix_id("report", alert.external_id or str(alert.id))
        external_refs = []
        if alert.url:
            external_refs.append(
                {
                    "source_name": alert.source,
                    "url": alert.url,
                }
            )

        labels = [
            f"severity:{(alert.severity or 'low').lower()}",
            f"type:{(alert.threat_type or 'informational').lower().replace(' ', '-')}",
        ]
        if alert.id in bookmarked_ids:
            labels.append("analyst:bookmarked")

        report_obj: Dict[str, Any] = {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created_by_ref": producer_id,
            "created": pub_ts,
            "modified": pub_ts,
            "published": pub_ts,
            "name": alert.title,
            "description": alert.summary or "",
            "report_types": ["threat-report"],
            "labels": labels,
            "object_refs": object_refs or [producer_id],
            "external_references": external_refs,
            "x_threatwatch_source": alert.source,
            "x_threatwatch_severity": alert.severity,
            "x_threatwatch_type": alert.threat_type,
            "x_threatwatch_matched_keyword": alert.matched_keyword,
            "x_threatwatch_classification_reason": alert.classification_reason,
            "x_threatwatch_recommended_triage": alert.recommended_triage,
        }
        objects.append(report_obj)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    filename = f"threatwatch_stix21_bundle_{stamp}.json"
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/stix+json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
