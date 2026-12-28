from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ThreatAlert, User, UserBookmark
from ..schemas import BookmarkToggleResponse, ThreatAlertOut
from ..security import get_current_user

router = APIRouter(prefix="/api/bookmarks", tags=["bookmarks"])


def _alert_to_out(alert: ThreatAlert, is_bookmarked: bool) -> ThreatAlertOut:
    data = ThreatAlertOut.model_validate(alert)
    return data.model_copy(update={"is_bookmarked": is_bookmarked})


@router.get("", response_model=List[ThreatAlertOut])
def get_bookmarks(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(ThreatAlert)
        .join(UserBookmark, UserBookmark.threat_id == ThreatAlert.id)
        .filter(UserBookmark.user_id == current_user.id)
        .order_by(ThreatAlert.published_at.desc())
        .all()
    )
    return [_alert_to_out(a, True) for a in rows]


@router.post("/{threat_id}", response_model=BookmarkToggleResponse)
def add_bookmark(
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat alert not found")

    existing = (
        db.query(UserBookmark)
        .filter(UserBookmark.user_id == current_user.id, UserBookmark.threat_id == threat_id)
        .first()
    )
    if not existing:
        db.add(UserBookmark(user_id=current_user.id, threat_id=threat_id))
        db.commit()

    return BookmarkToggleResponse(
        id=threat_id,
        is_bookmarked=True,
        message="Threat alert saved to your private watchlist.",
    )


@router.delete("/{threat_id}", response_model=BookmarkToggleResponse)
def remove_bookmark(
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat alert not found")

    existing = (
        db.query(UserBookmark)
        .filter(UserBookmark.user_id == current_user.id, UserBookmark.threat_id == threat_id)
        .first()
    )
    if existing:
        db.delete(existing)
        db.commit()

    return BookmarkToggleResponse(
        id=threat_id,
        is_bookmarked=False,
        message="Bookmark removed from your watchlist.",
    )


@router.post("/{threat_id}/toggle", response_model=BookmarkToggleResponse)
def toggle_bookmark(
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == threat_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Threat alert not found")

    existing = (
        db.query(UserBookmark)
        .filter(UserBookmark.user_id == current_user.id, UserBookmark.threat_id == threat_id)
        .first()
    )
    if existing:
        db.delete(existing)
        db.commit()
        return BookmarkToggleResponse(
            id=threat_id,
            is_bookmarked=False,
            message="Bookmark removed from your watchlist.",
        )

    db.add(UserBookmark(user_id=current_user.id, threat_id=threat_id))
    db.commit()
    return BookmarkToggleResponse(
        id=threat_id,
        is_bookmarked=True,
        message="Threat alert saved to your private watchlist.",
    )
