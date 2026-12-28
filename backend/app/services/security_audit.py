"""Structured security audit logging service (OWASP A09). Never logs secrets or passwords."""

import logging
from typing import Optional

from fastapi import Request
from sqlalchemy.orm import Session

from ..models import SecurityEvent

logger = logging.getLogger("cyber_threat_dashboard.security_audit")


def get_client_ip(request: Optional[Request]) -> str:
    if not request:
        return ""
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    real_ip = request.headers.get("x-real-ip", "").strip()
    if real_ip:
        return real_ip[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return ""


def log_security_event(
    db: Optional[Session],
    event_type: str,
    severity: str = "info",
    request: Optional[Request] = None,
    actor: str = "",
    detail: str = "",
) -> None:
    """Emit structured log and persist safely into security_events without raising."""
    client_ip = get_client_ip(request)
    path = str(request.url.path)[:255] if request else ""
    safe_actor = (actor or "").strip()[:120]
    safe_detail = (detail or "").strip()[:300]

    log_fn = logger.warning if severity in ("warn", "high") else logger.info
    log_fn(
        "SECURITY_EVENT type=%s severity=%s ip=%s path=%s actor=%s detail=%s",
        event_type,
        severity,
        client_ip or "-",
        path or "-",
        safe_actor or "-",
        safe_detail or "-",
    )

    if db is None:
        return
    try:
        ev = SecurityEvent(
            event_type=event_type[:64],
            severity=severity[:16],
            client_ip=client_ip,
            actor=safe_actor,
            path=path,
            detail=safe_detail,
        )
        db.add(ev)
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
