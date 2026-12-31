"""JWT-protected Incident Watchlist & Alert Rules API router."""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from ..config import DEFAULT_RATE_LIMIT
from ..database import get_db
from ..limiter import limiter
from ..models import AlertNotification, AlertRule, User
from ..security import get_current_user
from ..services.alert_rules import run_rule_backtest, validate_webhook_url

router = APIRouter(prefix="/api/alert-rules", tags=["alert-rules"])

VALID_SEVERITIES = {"High", "Medium", "Low"}
VALID_CHANNELS = {"in_app", "webhook", "email"}


class AlertRuleIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    keyword: str = Field(default="", max_length=120)
    min_severity: str = Field(default="High")
    threat_type: str = Field(default="All", max_length=64)
    match_my_stack: bool = Field(default=False)
    channel: str = Field(default="in_app")
    webhook_url: str = Field(default="", max_length=500)
    email_address: str = Field(default="", max_length=255)
    is_active: bool = Field(default=True)


class AlertRuleOut(BaseModel):
    id: int
    name: str
    keyword: str
    min_severity: str
    threat_type: str
    match_my_stack: bool
    channel: str
    webhook_url: str
    email_address: str
    is_active: bool
    match_count: int
    last_triggered_at: Optional[datetime]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertNotificationOut(BaseModel):
    id: int
    rule_id: int
    threat_id: int
    rule_name: str
    threat_title: str
    severity: str
    threat_type: str
    source: str
    matched_reason: str
    channel: str
    delivery_status: str
    is_read: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NotificationsResponse(BaseModel):
    items: List[AlertNotificationOut]
    unread_count: int


class TestRuleResponse(BaseModel):
    rule_id: int
    new_matches: int
    notifications: List[AlertNotificationOut]


class MarkReadPayload(BaseModel):
    notification_id: Optional[int] = None


def _validate_rule_payload(payload: AlertRuleIn) -> None:
    if payload.min_severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=400, detail="min_severity must be High, Medium, or Low.")
    if payload.channel not in VALID_CHANNELS:
        raise HTTPException(status_code=400, detail="channel must be in_app, webhook, or email.")
    if payload.channel == "webhook":
        ok, err = validate_webhook_url(payload.webhook_url)
        if not ok:
            raise HTTPException(status_code=400, detail=err)
    if payload.channel == "email" and "@" not in (payload.email_address or ""):
        raise HTTPException(status_code=400, detail="A valid email address is required for email alerts.")


@router.get("", response_model=List[AlertRuleOut])
def list_alert_rules(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(AlertRule)
        .filter(AlertRule.user_id == current_user.id)
        .order_by(AlertRule.created_at.desc())
        .all()
    )


@router.post("", response_model=AlertRuleOut, status_code=201)
@limiter.limit(DEFAULT_RATE_LIMIT)
def create_alert_rule(
    request: Request,
    payload: AlertRuleIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _validate_rule_payload(payload)
    rule = AlertRule(
        user_id=current_user.id,
        name=payload.name.strip(),
        keyword=payload.keyword.strip(),
        min_severity=payload.min_severity,
        threat_type=payload.threat_type.strip() or "All",
        match_my_stack=payload.match_my_stack,
        channel=payload.channel,
        webhook_url=payload.webhook_url.strip() if payload.channel == "webhook" else "",
        email_address=payload.email_address.strip() if payload.channel == "email" else "",
        is_active=payload.is_active,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@router.put("/{rule_id}", response_model=AlertRuleOut)
def update_alert_rule(
    rule_id: int,
    payload: AlertRuleIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rule = (
        db.query(AlertRule)
        .filter(AlertRule.id == rule_id, AlertRule.user_id == current_user.id)
        .first()
    )
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found.")
    _validate_rule_payload(payload)

    rule.name = payload.name.strip()
    rule.keyword = payload.keyword.strip()
    rule.min_severity = payload.min_severity
    rule.threat_type = payload.threat_type.strip() or "All"
    rule.match_my_stack = payload.match_my_stack
    rule.channel = payload.channel
    rule.webhook_url = payload.webhook_url.strip() if payload.channel == "webhook" else ""
    rule.email_address = payload.email_address.strip() if payload.channel == "email" else ""
    rule.is_active = payload.is_active
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}")
def delete_alert_rule(
    rule_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rule = (
        db.query(AlertRule)
        .filter(AlertRule.id == rule_id, AlertRule.user_id == current_user.id)
        .first()
    )
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found.")
    db.delete(rule)
    db.commit()
    return {"deleted": True, "id": rule_id}


@router.post("/{rule_id}/test", response_model=TestRuleResponse)
@limiter.limit("10/minute")
def test_alert_rule(
    request: Request,
    rule_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rule = (
        db.query(AlertRule)
        .filter(AlertRule.id == rule_id, AlertRule.user_id == current_user.id)
        .first()
    )
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found.")
    count, notifications = run_rule_backtest(db, rule, max_matches=10)
    return TestRuleResponse(
        rule_id=rule.id,
        new_matches=count,
        notifications=[AlertNotificationOut.model_validate(n) for n in notifications],
    )


@router.get("/notifications", response_model=NotificationsResponse)
def list_notifications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items = (
        db.query(AlertNotification)
        .filter(AlertNotification.user_id == current_user.id)
        .order_by(AlertNotification.created_at.desc())
        .limit(100)
        .all()
    )
    unread_count = (
        db.query(AlertNotification)
        .filter(AlertNotification.user_id == current_user.id, AlertNotification.is_read.is_(False))
        .count()
    )
    return NotificationsResponse(
        items=[AlertNotificationOut.model_validate(i) for i in items],
        unread_count=unread_count,
    )


@router.post("/notifications/mark-read")
def mark_notifications_read(
    payload: MarkReadPayload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AlertNotification).filter(
        AlertNotification.user_id == current_user.id,
        AlertNotification.is_read.is_(False),
    )
    if payload.notification_id is not None:
        q = q.filter(AlertNotification.id == payload.notification_id)
    updated = q.update({"is_read": True}, synchronize_session=False)
    db.commit()
    return {"updated": updated}
