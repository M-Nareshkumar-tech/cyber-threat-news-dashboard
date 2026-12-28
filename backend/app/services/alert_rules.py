"""Incident Watchlist & Alert Rules evaluation and SSRF-safe webhook dispatch."""

from datetime import datetime, timezone
import ipaddress
import json
import logging
import re
import socket
from typing import List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from ..models import AlertNotification, AlertRule, ThreatAlert, UserStack

logger = logging.getLogger("cyber_threat_dashboard.alert_rules")

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}


def _compile_word_boundary(term: str) -> Optional[re.Pattern]:
    clean = term.strip()
    if not clean:
        return None
    escaped = re.escape(clean)
    return re.compile(rf"(?<![a-zA-Z0-9]){escaped}(?![a-zA-Z0-9])", re.IGNORECASE)


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_webhook_url(url: str, resolve_dns: bool = False) -> Tuple[bool, str]:
    """Validate webhook URL and block private/loopback/link-local addresses (OWASP A10 SSRF)."""
    raw = (url or "").strip()
    if not raw:
        return False, "Webhook URL is required when channel is set to Webhook."
    parsed = urlparse(raw)
    if parsed.scheme not in ("https", "http"):
        return False, "Webhook URL must start with https:// or http://."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Webhook URL must include a valid hostname."
    if host in ("localhost", "localhost.localdomain", "0.0.0.0", "::1"):
        return False, "Localhost/loopback webhook URLs are not permitted."
    try:
        ip = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip):
            return False, "Private or reserved IP webhook URLs are not permitted."
    except ValueError:
        # Domain name — optionally resolve DNS and block any private/loopback target (anti-rebinding)
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    resolved = ipaddress.ip_address(info[4][0])
                    if _is_disallowed_ip(resolved):
                        return False, "Webhook domain resolves to a private or reserved IP address."
            except socket.gaierror:
                return False, "Webhook hostname could not be resolved."
    return True, ""


def _get_user_stack_items(db: Session, user_id: int) -> List[str]:
    row = db.query(UserStack).filter(UserStack.user_id == user_id).first()
    if not row:
        return []
    try:
        items = json.loads(row.items_json)
        return [str(i).strip() for i in items if str(i).strip()] if isinstance(items, list) else []
    except (ValueError, TypeError):
        return []


def evaluate_rule_against_alert(
    rule: AlertRule,
    alert: ThreatAlert,
    stack_items: List[str],
) -> Optional[str]:
    """Return a concise match reason if alert triggers rule, else None."""
    min_rank = SEVERITY_RANK.get(rule.min_severity, 3)
    alert_rank = SEVERITY_RANK.get(alert.severity, 1)
    if alert_rank < min_rank:
        return None

    if rule.threat_type and rule.threat_type.lower() != "all":
        if alert.threat_type.lower() != rule.threat_type.lower():
            return None

    haystack = " ".join(
        [alert.title or "", alert.summary or "", alert.matched_keyword or "", alert.source or ""]
    )
    reasons: List[str] = []

    if rule.keyword and rule.keyword.strip():
        pattern = _compile_word_boundary(rule.keyword)
        if not pattern or not pattern.search(haystack):
            return None
        reasons.append(f'matched keyword "{rule.keyword.strip()}"')

    if rule.match_my_stack:
        matched_tools: List[str] = []
        for tool in stack_items:
            pat = _compile_word_boundary(tool)
            if pat and pat.search(haystack):
                matched_tools.append(tool)
        if not matched_tools:
            return None
        reasons.append(f"affects My Stack ({', '.join(matched_tools[:3])})")

    if not reasons:
        reasons.append(
            f"{alert.severity} severity {alert.threat_type} rule match"
        )
    return "; ".join(reasons)


def _send_webhook(url: str, rule_name: str, alert: ThreatAlert, reason: str) -> bool:
    ok, _err = validate_webhook_url(url, resolve_dns=True)
    if not ok:
        return False

    lower_url = url.lower()
    summary_line = (
        f"[{alert.severity.upper()}] {alert.threat_type} — {alert.title}\n"
        f"Source: {alert.source} | Rule: {rule_name}\n"
        f"Reason: {reason}"
    )
    if alert.url:
        summary_line += f"\nLink: {alert.url}"

    if "discord.com/api/webhooks" in lower_url or "discordapp.com/api/webhooks" in lower_url:
        payload = {"content": summary_line[:1900]}
    elif "hooks.slack.com" in lower_url:
        payload = {"text": summary_line[:2900]}
    else:
        payload = {
            "event": "threat_alert_rule_match",
            "rule": rule_name,
            "severity": alert.severity,
            "threat_type": alert.threat_type,
            "title": alert.title,
            "source": alert.source,
            "url": alert.url,
            "reason": reason,
            "published_at": alert.published_at.isoformat() if alert.published_at else None,
        }

    try:
        with httpx.Client(timeout=5.0, follow_redirects=False) as client:
            resp = client.post(url, json=payload)
            return 200 <= resp.status_code < 300
    except Exception as exc:
        logger.warning("Webhook delivery failed for rule '%s': %s", rule_name, exc)
        return False


def _record_notification(
    db: Session,
    rule: AlertRule,
    alert: ThreatAlert,
    reason: str,
    send_external: bool = True,
) -> Optional[AlertNotification]:
    existing = (
        db.query(AlertNotification)
        .filter(AlertNotification.rule_id == rule.id, AlertNotification.threat_id == alert.id)
        .first()
    )
    if existing:
        return None

    delivery_status = "delivered"
    if rule.channel == "webhook" and rule.webhook_url:
        if send_external:
            sent = _send_webhook(rule.webhook_url, rule.name, alert, reason)
            delivery_status = "webhook_sent" if sent else "webhook_failed"
        else:
            delivery_status = "webhook_queued"
    elif rule.channel == "email":
        delivery_status = "email_queued"

    now = datetime.now(timezone.utc)
    notif = AlertNotification(
        user_id=rule.user_id,
        rule_id=rule.id,
        threat_id=alert.id,
        rule_name=rule.name,
        threat_title=alert.title,
        severity=alert.severity,
        threat_type=alert.threat_type,
        source=alert.source,
        matched_reason=reason[:300],
        channel=rule.channel,
        delivery_status=delivery_status,
        is_read=False,
        created_at=now,
    )
    db.add(notif)
    rule.match_count = (rule.match_count or 0) + 1
    rule.last_triggered_at = now
    return notif


def evaluate_rules_for_new_alerts(db: Session, new_alerts: List[ThreatAlert]) -> int:
    """Evaluate all active AlertRules against newly ingested ThreatAlerts."""
    if not new_alerts:
        return 0
    active_rules = db.query(AlertRule).filter(AlertRule.is_active.is_(True)).all()
    if not active_rules:
        return 0

    stack_cache = {}
    triggered = 0
    for rule in active_rules:
        if rule.match_my_stack and rule.user_id not in stack_cache:
            stack_cache[rule.user_id] = _get_user_stack_items(db, rule.user_id)
        stack_items = stack_cache.get(rule.user_id, [])

        for alert in new_alerts:
            reason = evaluate_rule_against_alert(rule, alert, stack_items)
            if not reason:
                continue
            notif = _record_notification(db, rule, alert, reason, send_external=True)
            if notif:
                triggered += 1

    if triggered:
        db.commit()
    return triggered


def run_rule_backtest(
    db: Session,
    rule: AlertRule,
    max_matches: int = 10,
) -> Tuple[int, List[AlertNotification]]:
    """Run an alert rule against existing alerts in SQLite (newest first)."""
    stack_items = _get_user_stack_items(db, rule.user_id) if rule.match_my_stack else []
    recent_alerts = (
        db.query(ThreatAlert).order_by(ThreatAlert.published_at.desc()).limit(250).all()
    )

    matched_notifications: List[AlertNotification] = []
    for alert in recent_alerts:
        reason = evaluate_rule_against_alert(rule, alert, stack_items)
        if not reason:
            continue
        # For webhook rules, only dispatch external test on the very first match to prevent spam
        should_send = rule.channel == "webhook" and len(matched_notifications) == 0
        notif = _record_notification(db, rule, alert, reason, send_external=should_send)
        if notif:
            matched_notifications.append(notif)
            if len(matched_notifications) >= max_matches:
                break

    if matched_notifications:
        db.commit()
        for n in matched_notifications:
            db.refresh(n)
    return len(matched_notifications), matched_notifications
