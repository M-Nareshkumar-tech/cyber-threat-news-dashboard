"""Advanced AI Threat Intelligence Copilot router with Gemini, My Stack awareness, and style modes."""

from collections import Counter
import re
from typing import Dict, List, Literal, Optional

import httpx
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..config import ASSISTANT_RATE_LIMIT, GEMINI_API_KEY, GEMINI_MODEL
from ..database import get_db
from ..limiter import limiter
from ..models import ThreatAlert

router = APIRouter(prefix="/api/assistant", tags=["assistant"])

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
STOP_WORDS = {
    "what", "are", "the", "is", "about", "tell", "me", "give", "show", "latest",
    "find", "for", "and", "with", "that", "this", "from", "have", "how", "why",
    "can", "you", "any", "all", "right", "now", "in", "on", "of", "to", "a", "an",
    "explain", "summary", "summarize", "list", "top", "most", "current", "active",
    "my", "stack", "affects", "affect", "affecting",
}

GREETING_WORDS = {"hi", "hello", "hey", "hii", "hiii", "yo", "vanakkam", "namaste"}
THANKS_WORDS = {"thanks", "thank", "thankyou", "ty", "ok", "okay", "cool", "nice", "super", "great"}


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., max_length=3000)


class ImageAttachment(BaseModel):
    base64: str = Field(..., max_length=6_000_000)
    mime_type: str = Field(..., max_length=64)


class AssistantChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=1500)
    alert_id: Optional[int] = None
    history: List[ChatMessage] = Field(default_factory=list, max_length=12)
    mode: Literal["concise", "detailed", "executive"] = "concise"
    stack_items: List[str] = Field(default_factory=list, max_length=40)
    image_base64: Optional[str] = Field(default=None, max_length=6_000_000)
    image_mime_type: Optional[str] = Field(default=None, max_length=64)
    images: List[ImageAttachment] = Field(default_factory=list, max_length=3)


class ReferencedAlert(BaseModel):
    id: int
    title: str
    threat_type: str
    severity: str
    source: str


class AssistantChatResponse(BaseModel):
    reply: str
    engine: Literal["gemini", "local_intel"]
    model: str
    referenced_alerts: List[ReferencedAlert]


class AssistantStatusResponse(BaseModel):
    gemini_enabled: bool
    model: str


def _detect_smalltalk(q_lower: str) -> Optional[str]:
    clean = re.sub(r"[^a-z\s]", "", q_lower).strip()
    words = clean.split()
    if not words:
        return None
    if len(words) <= 3 and (
        words[0] in GREETING_WORDS
        or "good morning" in clean
        or "good afternoon" in clean
        or "good evening" in clean
    ):
        return (
            "Hi! I'm **ThreatWatch AI Copilot**. How can I help you today?\n\n"
            "You can ask me:\n"
            "- **\"Which alerts affect my stack?\"** — personalized exposure check\n"
            "- **\"Top high-risk threats right now\"** — urgent alerts needing triage\n"
            "- **\"Most referenced CVEs\"** — hottest CVEs across your live feeds\n"
            "- **\"Write a Sigma rule or KQL query\"** — practical detection engineering"
        )
    if len(words) <= 3 and any(w in THANKS_WORDS for w in words):
        return "You're welcome! Ask anytime about a CVE, threat campaign, or your tech stack."
    if any(p in clean for p in ("who are you", "what can you do", "help me", "how to use")):
        return (
            "I'm **ThreatWatch AI Copilot**, your senior SOC analyst assistant.\n\n"
            "- **My Stack Analysis:** Checks live alerts affecting your configured technologies\n"
            "- **Multi-Mode Answers:** Switch between `Concise`, `Detailed`, and `Executive`\n"
            "- **Code & Rules:** Generates copyable YAML, KQL, or CLI verification snippets\n"
            "- **Live Grounding:** Every answer uses your real-time RSS database context."
        )
    return None


def _matches_stack_word_boundary(alert: ThreatAlert, stack_items: List[str]) -> List[str]:
    if not stack_items:
        return []
    hay = f"{alert.title} {alert.summary}"
    matched = []
    for item in stack_items:
        t = item.strip()
        if not t:
            continue
        pat = rf"(?<![a-zA-Z0-9_]){re.escape(t)}(?![a-zA-Z0-9_])"
        if re.search(pat, hay, re.IGNORECASE):
            matched.append(t)
    return matched


def _retrieve_relevant_alerts(
    db: Session,
    query: str,
    alert_id: Optional[int],
    stack_items: List[str],
    limit: int = 10,
) -> List[ThreatAlert]:
    results: List[ThreatAlert] = []
    seen_ids = set()

    if alert_id is not None:
        focused = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
        if focused:
            results.append(focused)
            seen_ids.add(focused.id)

    q_lower = query.lower()

    # Prioritize My Stack matches if user asks about "my stack" / "my tools" / "affect me"
    if stack_items and any(k in q_lower for k in ("my stack", "my tools", "affect me", "my tech", "exposure", "my software")):
        all_rows = db.query(ThreatAlert).order_by(ThreatAlert.published_at.desc()).limit(400).all()
        for a in all_rows:
            if a.id not in seen_ids and _matches_stack_word_boundary(a, stack_items):
                results.append(a)
                seen_ids.add(a.id)
            if len(results) >= limit:
                break
        if results:
            return results

    category_map = {
        "zero-day": "Zero-Day",
        "zero day": "Zero-Day",
        "0-day": "Zero-Day",
        "ransomware": "Ransomware",
        "spyware": "Spyware",
        "phishing": "Phishing",
        "data breach": "Data Breach",
        "breach": "Data Breach",
        "malware": "Malware",
        "cve": "CVE",
        "informational": "Informational",
    }
    matched_cat = next((v for k, v in category_map.items() if k in q_lower), None)

    q_obj = db.query(ThreatAlert)
    if matched_cat:
        q_obj = q_obj.filter(ThreatAlert.threat_type == matched_cat)
    elif "high" in q_lower or "critical" in q_lower or "urgent" in q_lower:
        q_obj = q_obj.filter(ThreatAlert.severity == "High")
    else:
        tokens = [t for t in re.findall(r"[a-zA-Z0-9-]{3,}", q_lower) if t not in STOP_WORDS]
        if tokens:
            conditions = []
            for tok in tokens[:5]:
                pat = f"%{tok}%"
                conditions.extend(
                    [
                        ThreatAlert.title.ilike(pat),
                        ThreatAlert.summary.ilike(pat),
                        ThreatAlert.source.ilike(pat),
                        ThreatAlert.matched_keyword.ilike(pat),
                    ]
                )
            q_obj = q_obj.filter(or_(*conditions))
        else:
            q_obj = q_obj.filter(ThreatAlert.severity == "High")

    candidates = q_obj.order_by(ThreatAlert.published_at.desc()).limit(limit * 2).all()
    for a in candidates:
        if a.id not in seen_ids:
            results.append(a)
            seen_ids.add(a.id)
        if len(results) >= limit:
            break

    if not results:
        results = (
            db.query(ThreatAlert)
            .filter(ThreatAlert.severity == "High")
            .order_by(ThreatAlert.published_at.desc())
            .limit(limit)
            .all()
        )
    return results


def _build_local_reply(
    db: Session,
    query: str,
    relevant: List[ThreatAlert],
    focused_alert: Optional[ThreatAlert],
    stack_items: List[str],
) -> str:
    q_lower = query.lower()
    smalltalk = _detect_smalltalk(q_lower)
    if smalltalk:
        return smalltalk

    if focused_alert and (
        "this alert" in q_lower
        or "explain" in q_lower
        or "summarize" in q_lower
        or "triage" in q_lower
        or len(query.strip()) < 40
    ):
        cves = list(dict.fromkeys(CVE_RE.findall(f"{focused_alert.title} {focused_alert.summary}")))
        cve_line = f"\n- **CVEs:** {', '.join(c.upper() for c in cves)}" if cves else ""
        return (
            f"**Analysis:** {focused_alert.title}\n\n"
            f"- **Type:** {focused_alert.threat_type} | **Severity:** {focused_alert.severity}\n"
            f"- **Source:** {focused_alert.source}{cve_line}\n"
            f"- **Why Flagged:** {focused_alert.classification_reason}\n"
            f"- **Summary:** {focused_alert.summary}\n\n"
            f"**Recommended Triage:** {focused_alert.recommended_triage}"
        )

    if stack_items and any(k in q_lower for k in ("my stack", "my tools", "affect me", "my tech", "exposure")):
        hits = []
        for a in relevant:
            m = _matches_stack_word_boundary(a, stack_items)
            if m:
                hits.append((a, m))
        if hits:
            bullets = "\n".join(
                f"- **[{a.severity} | {', '.join(m)}]** {a.title} _({a.source})_"
                for a, m in hits[:6]
            )
            return f"Found **{len(hits)}** live alerts matching your stack (**{', '.join(stack_items)}**):\n\n{bullets}"
        return f"No alerts matched your configured stack (**{', '.join(stack_items)}**) in the recent feed."

    all_alerts = db.query(ThreatAlert).all()
    total = len(all_alerts)
    sev_counts = Counter(a.severity for a in all_alerts)
    type_counts = Counter(a.threat_type for a in all_alerts)

    if "cve" in q_lower and ("most" in q_lower or "top" in q_lower or "list" in q_lower or "referenced" in q_lower):
        cve_counter: Counter = Counter()
        for a in all_alerts:
            for c in set(m.upper() for m in CVE_RE.findall(f"{a.title} {a.summary}")):
                cve_counter[c] += 1
        top_cves = cve_counter.most_common(8)
        if top_cves:
            return (
                f"**Most Referenced CVEs** across **{total}** live alerts:\n\n"
                + "\n".join(f"- **{cve}** — {cnt} alert{'s' if cnt != 1 else ''}" for cve, cnt in top_cves)
            )

    if any(w in q_lower for w in ("overview", "posture", "summary", "stats", "status")):
        top_types = ", ".join(f"{k} ({v})" for k, v in type_counts.most_common(6))
        return (
            f"**Live Threat Posture** ({total} tracked alerts):\n\n"
            f"- **Severity:** High: **{sev_counts.get('High', 0)}** | Medium: **{sev_counts.get('Medium', 0)}** | Low: **{sev_counts.get('Low', 0)}**\n"
            f"- **Top Categories:** {top_types}\n\n"
            + "\n".join(f"- **[{a.threat_type} | {a.severity}]** {a.title} _({a.source})_" for a in relevant[:5])
        )

    bullets = "\n".join(
        f"- **[{a.threat_type} | {a.severity}]** {a.title} _({a.source})_"
        for a in relevant[:5]
    )
    return (
        f"Relevant live alerts from your database:\n\n{bullets}\n\n"
        f"*(Local Intel Mode — add `GEMINI_API_KEY` to `backend/.env` for live Gemini replies.)*"
    )


async def _call_gemini(
    query: str,
    history: List[ChatMessage],
    relevant: List[ThreatAlert],
    total_alerts: int,
    mode: str,
    stack_items: List[str],
    images: Optional[List[ImageAttachment]] = None,
) -> Optional[str]:
    if not GEMINI_API_KEY:
        return None

    mode_instruction = {
        "concise": "Respond concisely with crisp, scannable bullet points (under 180 words unless code is requested).",
        "detailed": "Provide a thorough, technical SOC analyst breakdown including root cause, attack vectors, concrete mitigation steps, and fenced code snippets (YAML/KQL/bash) whenever helpful.",
        "executive": "Write in clear, non-technical executive language suitable for a CISO or leadership briefing. Focus on business risk, impact, and top 2-3 recommended priorities.",
    }.get(mode, "Respond concisely with clear bullets.")

    stack_context = (
        f"User's configured tech stack: {', '.join(stack_items)}. Highlight whenever a threat impacts any of these technologies."
        if stack_items
        else "User has not configured a tech stack yet."
    )

    context_lines = [
        f"- [{a.threat_type} | {a.severity}] {a.title} (Source: {a.source}) | Triage: {a.recommended_triage} | Summary: {a.summary[:220]}"
        for a in relevant[:10]
    ]

    system_prompt = (
        "You are ThreatWatch AI Copilot, a senior SOC Threat Intelligence Analyst. "
        f"{mode_instruction}\n"
        f"{stack_context}\n"
        "Ground threat-specific answers in the live RSS alert context below; clearly note when sharing general cybersecurity knowledge. "
        "Never fabricate CVE IDs. Support both English and Tanglish naturally if the user writes in Tanglish.\n\n"
        f"Total live alerts in database: {total_alerts}\n"
        "Relevant live alerts:\n" + "\n".join(context_lines)
    )

    contents: List[Dict] = []
    for msg in history[-8:]:
        contents.append(
            {
                "role": "user" if msg.role == "user" else "model",
                "parts": [{"text": msg.content}],
            }
        )
    user_parts: List[Dict] = [{"text": query}]
    allowed_mimes = {"image/png", "image/jpeg", "image/webp", "image/gif"}
    for img in (images or [])[:3]:
        if img.base64 and img.mime_type and img.mime_type.lower() in allowed_mimes:
            clean_b64 = img.base64.split(",", 1)[-1].strip()
            user_parts.append(
                {
                    "inline_data": {
                        "mime_type": img.mime_type.lower(),
                        "data": clean_b64,
                    }
                }
            )
    contents.append({"role": "user", "parts": user_parts})

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
        "generationConfig": {
            "temperature": 0.35 if mode != "executive" else 0.3,
            "maxOutputTokens": 2048,
        },
    }

    try:
        async with httpx.AsyncClient(timeout=22.0) as client:
            resp = await client.post(url, params={"key": GEMINI_API_KEY}, json=payload)
            resp.raise_for_status()
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                return None
            parts = candidates[0].get("content", {}).get("parts") or []
            text = "".join(p.get("text", "") for p in parts).strip()
            return text or None
    except Exception:
        return None


@router.get("/status", response_model=AssistantStatusResponse)
def assistant_status():
    return AssistantStatusResponse(
        gemini_enabled=bool(GEMINI_API_KEY),
        model=GEMINI_MODEL if GEMINI_API_KEY else "local-sqlite-rag",
    )


@router.post("/chat", response_model=AssistantChatResponse)
@limiter.limit(ASSISTANT_RATE_LIMIT)
async def chat_assistant(
    request: Request,
    payload: AssistantChatRequest,
    db: Session = Depends(get_db),
):
    relevant = _retrieve_relevant_alerts(
        db, payload.message, payload.alert_id, payload.stack_items, limit=10
    )
    focused = (
        db.query(ThreatAlert).filter(ThreatAlert.id == payload.alert_id).first()
        if payload.alert_id is not None
        else None
    )
    total_alerts = db.query(ThreatAlert).count()
    is_smalltalk = _detect_smalltalk(payload.message.lower()) is not None

    all_images: List[ImageAttachment] = list(payload.images or [])
    if payload.image_base64 and payload.image_mime_type and len(all_images) < 3:
        all_images.append(
            ImageAttachment(base64=payload.image_base64, mime_type=payload.image_mime_type)
        )

    gemini_reply = await _call_gemini(
        payload.message,
        payload.history,
        relevant,
        total_alerts,
        payload.mode,
        payload.stack_items,
        all_images,
    )
    if gemini_reply:
        reply_text = gemini_reply
        engine: Literal["gemini", "local_intel"] = "gemini"
        model_name = GEMINI_MODEL
    elif all_images:
        reply_text = (
            "Image analysis requires live **Gemini AI** (`GEMINI_API_KEY` in `backend/.env`). "
            "Please verify your API key and rate limit, then try uploading the screenshot again."
        )
        engine = "local_intel"
        model_name = "local-sqlite-rag"
    else:
        reply_text = _build_local_reply(db, payload.message, relevant, focused, payload.stack_items)
        engine = "local_intel"
        model_name = "local-sqlite-rag"

    refs = [] if is_smalltalk else [
        ReferencedAlert(
            id=a.id,
            title=a.title,
            threat_type=a.threat_type,
            severity=a.severity,
            source=a.source,
        )
        for a in relevant[:4]
    ]

    return AssistantChatResponse(
        reply=reply_text,
        engine=engine,
        model=model_name,
        referenced_alerts=refs,
    )
