from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

from .database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="analyst")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True)
    external_id = Column(String(128), unique=True, nullable=False, index=True)
    title = Column(String(500), nullable=False)
    summary = Column(Text, nullable=False, default="")
    url = Column(String(1000), nullable=False, default="")
    source = Column(String(150), nullable=False, index=True)
    threat_type = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)
    matched_keyword = Column(String(120), nullable=False, default="")
    classification_reason = Column(Text, nullable=False, default="")
    severity_keyword = Column(String(120), nullable=False, default="")
    severity_reason = Column(Text, nullable=False, default="")
    recommended_triage = Column(Text, nullable=False, default="")
    is_bookmarked = Column(Boolean, nullable=False, default=False, index=True)
    is_sample = Column(Boolean, nullable=False, default=False)
    published_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class UserBookmark(Base):
    __tablename__ = "user_bookmarks"
    __table_args__ = (UniqueConstraint("user_id", "threat_id", name="uq_user_threat_bookmark"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    threat_id = Column(Integer, ForeignKey("threat_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class UserStack(Base):
    __tablename__ = "user_stacks"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    items_json = Column(Text, nullable=False, default="[]")
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    keyword = Column(String(120), nullable=False, default="")
    min_severity = Column(String(16), nullable=False, default="High")  # "High" | "Medium" | "Low"
    threat_type = Column(String(64), nullable=False, default="All")
    match_my_stack = Column(Boolean, nullable=False, default=False)
    channel = Column(String(32), nullable=False, default="in_app")  # "in_app" | "webhook" | "email"
    webhook_url = Column(String(500), nullable=False, default="")
    email_address = Column(String(255), nullable=False, default="")
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    match_count = Column(Integer, nullable=False, default=0)
    last_triggered_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class AlertNotification(Base):
    __tablename__ = "alert_notifications"
    __table_args__ = (UniqueConstraint("rule_id", "threat_id", name="uq_rule_threat_notification"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id = Column(Integer, ForeignKey("alert_rules.id", ondelete="CASCADE"), nullable=False, index=True)
    threat_id = Column(Integer, ForeignKey("threat_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_name = Column(String(120), nullable=False)
    threat_title = Column(String(500), nullable=False)
    severity = Column(String(16), nullable=False)
    threat_type = Column(String(64), nullable=False)
    source = Column(String(150), nullable=False)
    matched_reason = Column(String(300), nullable=False, default="")
    channel = Column(String(32), nullable=False, default="in_app")
    delivery_status = Column(String(32), nullable=False, default="delivered")
    is_read = Column(Boolean, nullable=False, default=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class SyncState(Base):
    __tablename__ = "sync_state"

    id = Column(Integer, primary_key=True, default=1)
    mode = Column(String(32), nullable=False, default="offline_sample")  # "live" | "offline_sample"
    last_synced_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    feeds_attempted = Column(Integer, nullable=False, default=0)
    feeds_succeeded = Column(Integer, nullable=False, default=0)
    total_ingested = Column(Integer, nullable=False, default=0)
    status_message = Column(String(300), nullable=False, default="Initialized with local sample dataset.")


class SecurityEvent(Base):
    """Durable OWASP A09 security audit trail (never stores secrets, passwords, or tokens)."""

    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="info")  # "info" | "warn" | "high"
    client_ip = Column(String(64), nullable=False, default="")
    actor = Column(String(120), nullable=False, default="")
    path = Column(String(255), nullable=False, default="")
    detail = Column(String(300), nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
