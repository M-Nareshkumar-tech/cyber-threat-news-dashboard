from typing import List, Optional, Set
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..config import SYNC_RATE_LIMIT
from ..database import get_db
from ..limiter import limiter
from ..models import SyncState, ThreatAlert, User, UserBookmark
from ..schemas import SyncStatusResponse, ThreatAlertOut, ThreatListResponse
from ..security import get_optional_user
from ..services.rss_parser import sync_feeds

router = APIRouter(prefix="/api", tags=["feeds"])


def _user_bookmarked_ids(db: Session, user: Optional[User]) -> Set[int]:
    if not user:
        return set()
    rows = db.query(UserBookmark.threat_id).filter(UserBookmark.user_id == user.id).all()
    return {r[0] for r in rows}


def _serialize_alert(alert: ThreatAlert, bookmarked_ids: Set[int]) -> ThreatAlertOut:
    data = ThreatAlertOut.model_validate(alert)
    return data.model_copy(update={"is_bookmarked": alert.id in bookmarked_ids})


@router.get("/threats", response_model=ThreatListResponse)
def list_threats(
    q: Optional[str] = Query(default=None, description="Search in title, summary, source, or keyword"),
    severity: Optional[str] = Query(default=None, description="Filter by severity: High, Medium, Low"),
    threat_type: Optional[str] = Query(default=None, description="Filter by threat type"),
    source: Optional[str] = Query(default=None, description="Filter by RSS source"),
    bookmarked_only: bool = Query(default=False, description="Return only current user's bookmarked alerts"),
    sort: str = Query(default="newest", description="Sort order: newest, oldest, severity"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=5000, ge=1, le=5000),
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    bookmarked_ids = _user_bookmarked_ids(db, current_user)
    query = db.query(ThreatAlert)

    if q and q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            or_(
                ThreatAlert.title.ilike(pattern),
                ThreatAlert.summary.ilike(pattern),
                ThreatAlert.source.ilike(pattern),
                ThreatAlert.matched_keyword.ilike(pattern),
                ThreatAlert.threat_type.ilike(pattern),
            )
        )

    if severity and severity.lower() != "all":
        query = query.filter(ThreatAlert.severity.ilike(severity))

    if threat_type and threat_type.lower() != "all":
        query = query.filter(ThreatAlert.threat_type.ilike(threat_type))

    if source and source.lower() != "all":
        query = query.filter(ThreatAlert.source == source)

    if bookmarked_only:
        if not current_user or not bookmarked_ids:
            state = db.query(SyncState).filter(SyncState.id == 1).first()
            return ThreatListResponse(
                items=[],
                total=0,
                page=page,
                page_size=page_size,
                mode=state.mode if state else "offline_sample",
            )
        query = query.filter(ThreatAlert.id.in_(bookmarked_ids))

    total = query.count()

    if sort == "oldest":
        query = query.order_by(ThreatAlert.published_at.asc())
    elif sort == "severity":
        items = query.order_by(ThreatAlert.published_at.desc()).all()
        order = {"High": 0, "Medium": 1, "Low": 2}
        items.sort(key=lambda a: order.get(a.severity, 3))
        start = (page - 1) * page_size
        paged = items[start : start + page_size]
        state = db.query(SyncState).filter(SyncState.id == 1).first()
        return ThreatListResponse(
            items=[_serialize_alert(i, bookmarked_ids) for i in paged],
            total=total,
            page=page,
            page_size=page_size,
            mode=state.mode if state else "offline_sample",
        )
    else:
        query = query.order_by(ThreatAlert.published_at.desc())

    items = query.offset((page - 1) * page_size).limit(page_size).all()
    state = db.query(SyncState).filter(SyncState.id == 1).first()

    return ThreatListResponse(
        items=[_serialize_alert(i, bookmarked_ids) for i in items],
        total=total,
        page=page,
        page_size=page_size,
        mode=state.mode if state else "offline_sample",
    )


@router.get("/threats/{threat_id}", response_model=ThreatAlertOut)
def get_threat(
    threat_id: int,
    current_user: Optional[User] = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat alert not found")
    bookmarked_ids = _user_bookmarked_ids(db, current_user)
    return _serialize_alert(alert, bookmarked_ids)


@router.get("/sources", response_model=List[str])
def list_sources(db: Session = Depends(get_db)):
    rows = db.query(ThreatAlert.source).distinct().order_by(ThreatAlert.source.asc()).all()
    return [row[0] for row in rows]


@router.get("/status", response_model=SyncStatusResponse)
def get_sync_status(db: Session = Depends(get_db)):
    state = db.query(SyncState).filter(SyncState.id == 1).first()
    if not state:
        raise HTTPException(status_code=404, detail="Sync state not initialized")
    return SyncStatusResponse(
        mode=state.mode,
        last_synced_at=state.last_synced_at,
        feeds_attempted=state.feeds_attempted,
        feeds_succeeded=state.feeds_succeeded,
        total_ingested=state.total_ingested,
        status_message=state.status_message,
        new_alerts=0,
    )


@router.post("/sync", response_model=SyncStatusResponse)
@limiter.limit(SYNC_RATE_LIMIT)
def trigger_sync(request: Request, db: Session = Depends(get_db)):
    state, new_count = sync_feeds(db)
    return SyncStatusResponse(
        mode=state.mode,
        last_synced_at=state.last_synced_at,
        feeds_attempted=state.feeds_attempted,
        feeds_succeeded=state.feeds_succeeded,
        total_ingested=state.total_ingested,
        status_message=state.status_message,
        new_alerts=new_count,
    )
