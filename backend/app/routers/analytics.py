from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import SyncState, ThreatAlert, User, UserBookmark
from ..schemas import (
    AnalyticsResponse,
    DailyTrendPoint,
    SeverityCount,
    SourceCount,
    TypeCount,
)
from ..security import get_optional_user

router = APIRouter(prefix="/api/analytics", tags=["analytics"])

TYPE_COLORS = {
    "Ransomware": "#f43f5e",
    "Zero-Day": "#e11d48",
    "Spyware": "#ec4899",
    "Phishing": "#f59e0b",
    "Malware": "#a855f7",
    "CVE": "#38bdf8",
    "Data Breach": "#14b8a6",
    "Informational": "#64748b",
}

SEVERITY_COLORS = {
    "High": "#f43f5e",
    "Medium": "#f59e0b",
    "Low": "#10b981",
}


@router.get("", response_model=AnalyticsResponse)
def get_analytics(
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    alerts = db.query(ThreatAlert).all()
    state = db.query(SyncState).filter(SyncState.id == 1).first()

    total_threats = len(alerts)
    high_risk = sum(1 for a in alerts if a.severity == "High")
    medium_risk = sum(1 for a in alerts if a.severity == "Medium")
    low_risk = sum(1 for a in alerts if a.severity == "Low")
    bookmarked = (
        db.query(UserBookmark).filter(UserBookmark.user_id == current_user.id).count()
        if current_user
        else 0
    )

    type_counter = Counter(a.threat_type for a in alerts)
    by_type = [
        TypeCount(name=t_name, value=count, color=TYPE_COLORS.get(t_name, "#64748b"))
        for t_name, count in type_counter.most_common()
    ]

    by_severity = [
        SeverityCount(name="High", value=high_risk, color=SEVERITY_COLORS["High"]),
        SeverityCount(name="Medium", value=medium_risk, color=SEVERITY_COLORS["Medium"]),
        SeverityCount(name="Low", value=low_risk, color=SEVERITY_COLORS["Low"]),
    ]

    source_counter = Counter(a.source for a in alerts)
    active_sources = len(source_counter)
    top_sources = [
        SourceCount(name=src, value=cnt)
        for src, cnt in source_counter.most_common(8)
    ]

    today = datetime.now(timezone.utc).date()
    day_buckets = {
        today - timedelta(days=offset): {"total": 0, "high": 0, "medium": 0, "low": 0}
        for offset in range(6, -1, -1)
    }

    for alert in alerts:
        pub = alert.published_at
        if pub is None:
            continue
        if pub.tzinfo is None:
            pub = pub.replace(tzinfo=timezone.utc)
        alert_date = pub.astimezone(timezone.utc).date()
        if alert_date in day_buckets:
            day_buckets[alert_date]["total"] += 1
            sev_key = alert.severity.lower()
            if sev_key in day_buckets[alert_date]:
                day_buckets[alert_date][sev_key] += 1

    trend_7d = [
        DailyTrendPoint(
            date=d.isoformat(),
            label=d.strftime("%b %d"),
            total=vals["total"],
            high=vals["high"],
            medium=vals["medium"],
            low=vals["low"],
        )
        for d, vals in day_buckets.items()
    ]

    return AnalyticsResponse(
        total_threats=total_threats,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        bookmarked=bookmarked,
        active_sources=active_sources,
        mode=state.mode if state else "offline_sample",
        last_synced_at=state.last_synced_at if state else None,
        by_type=by_type,
        by_severity=by_severity,
        trend_7d=trend_7d,
        top_sources=top_sources,
    )
