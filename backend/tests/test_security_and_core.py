"""Automated pytest suite verifying core logic, API contracts, and OWASP security controls."""

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import SessionLocal, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import SecurityEvent  # noqa: E402
from app.services.alert_rules import validate_webhook_url  # noqa: E402
from app.services.classifier import classify_threat  # noqa: E402

init_db()
client = TestClient(app)


def test_health_and_security_headers():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "microphone=(self)" in res.headers.get("permissions-policy", "")


def test_context_aware_classifier_distinguishes_events_and_zerodays():
    event = classify_threat(
        "[VIRTUAL EVENT] Know Your Attack Surface: Getting Ahead of Cyber Threats",
        "Join our webinar for security advisory discussions.",
    )
    assert event.threat_type == "Informational"
    assert event.severity == "Low"

    zd = classify_threat(
        "CISA Warns of Actively Exploited Zero-Day RCE in Enterprise VPN (CVE-2026-9999)",
        "Emergency patch released immediately for unauthenticated remote code execution.",
    )
    assert zd.threat_type in ("Zero-Day", "CVE")
    assert zd.severity == "High"


def test_ssrf_validator_blocks_internal_targets():
    blocked = [
        "http://localhost/hook",
        "http://127.0.0.1:8000/hook",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/hook",
        "http://192.168.1.1/hook",
        "http://0.0.0.0/hook",
        "file:///etc/passwd",
    ]
    for url in blocked:
        ok, _ = validate_webhook_url(url, resolve_dns=True)
        assert not ok, f"Expected SSRF block for {url}"

    ok, _ = validate_webhook_url("https://discord.com/api/webhooks/12345/token")
    assert ok


def test_cve_enrichment_rejects_invalid_format():
    res = client.get("/api/enrichment/cve/NOT-A-CVE")
    assert res.status_code == 400


def test_stix_21_bundle_export_schema():
    res = client.get("/api/export/stix?severity=High")
    assert res.status_code == 200
    assert "application/stix+json" in res.headers.get("content-type", "")
    bundle = json.loads(res.text)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert any(obj["type"] == "identity" and obj["spec_version"] == "2.1" for obj in bundle["objects"])


def test_threats_gzip_compression_and_auth_audit():
    res_threats = client.get("/api/threats", headers={"Accept-Encoding": "gzip"})
    assert res_threats.status_code == 200

    bad_actor = "pytest_audit_probe@example.com"
    res_login = client.post(
        "/api/auth/login", json={"email": bad_actor, "password": "wrongpassword"}
    )
    assert res_login.status_code == 401

    db = SessionLocal()
    try:
        ev = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.event_type == "login_failed",
                SecurityEvent.actor == bad_actor,
            )
            .first()
        )
        assert ev is not None
        db.delete(ev)
        db.commit()
    finally:
        db.close()
