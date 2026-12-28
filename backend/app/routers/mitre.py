"""One-click MITRE ATT&CK mapping & draft Sigma/KQL rule generator powered by Gemini."""

import json
import re
from typing import Dict, List, Literal, Optional

import httpx
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..config import ASSISTANT_RATE_LIMIT, GEMINI_API_KEY, GEMINI_MODEL
from ..limiter import limiter

router = APIRouter(prefix="/api/ai", tags=["ai"])


class MitreSigmaRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=600)
    summary: str = Field(default="", max_length=2000)
    threat_type: str = Field(default="Informational", max_length=64)
    severity: str = Field(default="Low", max_length=32)
    matched_keywords: List[str] = Field(default_factory=list, max_length=12)


class MitreTactic(BaseModel):
    id: str
    name: str


class MitreTechnique(BaseModel):
    id: str
    name: str
    reason: str


class MitreSigmaResponse(BaseModel):
    engine: Literal["gemini", "local_fallback"]
    mitre_tactics: List[MitreTactic]
    mitre_techniques: List[MitreTechnique]
    sigma_rule: str
    kql_query: str
    analyst_note: str


# Clean, deterministic fallback mappings if Gemini key is absent, rate-limited, or returns invalid JSON
FALLBACK_LIBRARY: Dict[str, Dict] = {
    "Zero-Day": {
        "tactics": [{"id": "TA0001", "name": "Initial Access"}, {"id": "TA0002", "name": "Execution"}],
        "techniques": [
            {"id": "T1190", "name": "Exploit Public-Facing Application", "reason": "Zero-day flaws frequently target exposed services before patches exist."},
            {"id": "T1203", "name": "Exploitation for Client Execution", "reason": "Unpatched client or browser flaws enable code execution."},
        ],
    },
    "CVE": {
        "tactics": [{"id": "TA0001", "name": "Initial Access"}, {"id": "TA0004", "name": "Privilege Escalation"}],
        "techniques": [
            {"id": "T1190", "name": "Exploit Public-Facing Application", "reason": "Known CVEs on exposed services are commonly probed and exploited."},
            {"id": "T1068", "name": "Exploitation for Privilege Escalation", "reason": "Local or authenticated flaws can escalate attacker privileges."},
        ],
    },
    "Ransomware": {
        "tactics": [{"id": "TA0040", "name": "Impact"}, {"id": "TA0008", "name": "Lateral Movement"}],
        "techniques": [
            {"id": "T1486", "name": "Data Encrypted for Impact", "reason": "Ransomware encrypts files to disrupt operations and extort payment."},
            {"id": "T1490", "name": "Inhibit System Recovery", "reason": "Operators commonly delete shadow copies or backups before encryption."},
        ],
    },
    "Phishing": {
        "tactics": [{"id": "TA0001", "name": "Initial Access"}, {"id": "TA0006", "name": "Credential Access"}],
        "techniques": [
            {"id": "T1566", "name": "Phishing", "reason": "Malicious emails, links, or lures are the primary delivery vector."},
            {"id": "T1078", "name": "Valid Accounts", "reason": "Stolen credentials are reused to access SSO or cloud portals."},
        ],
    },
    "Malware": {
        "tactics": [{"id": "TA0002", "name": "Execution"}, {"id": "TA0003", "name": "Persistence"}],
        "techniques": [
            {"id": "T1204", "name": "User Execution", "reason": "Malware payloads often rely on trojanized installers or attachments."},
            {"id": "T1059", "name": "Command and Scripting Interpreter", "reason": "Loaders frequently invoke scripts to stage payloads."},
        ],
    },
    "Spyware": {
        "tactics": [{"id": "TA0009", "name": "Collection"}, {"id": "TA0011", "name": "Command and Control"}],
        "techniques": [
            {"id": "T1005", "name": "Data from Local System", "reason": "Spyware harvests contacts, messages, files, and credentials."},
            {"id": "T1071", "name": "Application Layer Protocol", "reason": "Surveillance implants blend C2 traffic into standard HTTPS."},
        ],
    },
    "Data Breach": {
        "tactics": [{"id": "TA0010", "name": "Exfiltration"}, {"id": "TA0006", "name": "Credential Access"}],
        "techniques": [
            {"id": "T1530", "name": "Data from Cloud Storage", "reason": "Misconfigured buckets or stolen tokens expose stored records."},
            {"id": "T1041", "name": "Exfiltration Over C2 Channel", "reason": "Unauthorized bulk transfers move sensitive data outside the org."},
        ],
    },
}


def _slug_title(title: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9\s-]", "", title).strip()
    return cleaned[:70] if cleaned else "Threat Intelligence Alert"


def _build_fallback(req: MitreSigmaRequest) -> MitreSigmaResponse:
    lib = FALLBACK_LIBRARY.get(req.threat_type) or FALLBACK_LIBRARY["CVE"]
    safe_title = _slug_title(req.title)
    kw = (req.matched_keywords[0] if req.matched_keywords else req.threat_type).lower()
    level = "high" if req.severity == "High" else ("medium" if req.severity == "Medium" else "low")
    tags_yaml = "\n".join(f"  - attack.{t['id'].lower()}" for t in lib["techniques"][:2])

    sigma_yaml = f"""title: Detect Activity Related to {safe_title}
status: experimental
description: Draft detection rule generated for {req.threat_type} alert monitoring.
logsource:
  category: network_connection
detection:
  selection:
    DestinationHostname|contains:
      - '{kw}'
  condition: selection
falsepositives:
  - Legitimate administrative or vendor traffic matching keyword '{kw}'
level: {level}
tags:
{tags_yaml}"""

    kql = f"""DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has "{kw}" or ActionType has "ConnectionSuccess"
| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName
| order by Timestamp desc
| take 50"""

    note = (
        f"Validate whether systems or users are exposed to this {req.threat_type} activity, "
        "and tune the draft rule's indicators with verified IOCs before enabling alerts."
    )

    return MitreSigmaResponse(
        engine="local_fallback",
        mitre_tactics=[MitreTactic(**t) for t in lib["tactics"]],
        mitre_techniques=[MitreTechnique(**t) for t in lib["techniques"]],
        sigma_rule=sigma_yaml,
        kql_query=kql,
        analyst_note=note,
    )


def _strip_json_fences(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


async def _call_gemini_structured(req: MitreSigmaRequest) -> Optional[MitreSigmaResponse]:
    if not GEMINI_API_KEY:
        return None

    system_prompt = (
        "You are a senior SOC detection engineer. Given a cybersecurity threat alert, "
        "respond ONLY with a valid JSON object (no markdown fences, no extra prose) using this exact schema:\n"
        "{\n"
        '  "mitre_tactics": [{"id": "TA0001", "name": "Initial Access"}],\n'
        '  "mitre_techniques": [{"id": "T1190", "name": "Exploit Public-Facing Application", "reason": "One concise sentence"}],\n'
        '  "sigma_rule": "valid draft Sigma YAML rule string using \\n newlines",\n'
        '  "kql_query": "short Microsoft Sentinel/Defender KQL hunting query string using \\n newlines",\n'
        '  "analyst_note": "1-2 concise sentences of immediate defensive advice"\n'
        "}\n"
        "Rules: max 3 tactics, max 3-4 most relevant techniques. Keep sigma_rule valid YAML with title, status: experimental, logsource, detection, condition, level. Never invent fake CVE IDs."
    )

    user_prompt = (
        f"Title: {req.title}\n"
        f"Threat Type: {req.threat_type}\n"
        f"Severity: {req.severity}\n"
        f"Matched Keywords: {', '.join(req.matched_keywords) or 'none'}\n"
        f"Summary: {req.summary}"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 2048,
            "responseMimeType": "application/json",
        },
    }

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, params={"key": GEMINI_API_KEY}, json=payload)
            resp.raise_for_status()
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                return None
            parts = candidates[0].get("content", {}).get("parts") or []
            raw_text = "".join(p.get("text", "") for p in parts).strip()
            parsed = json.loads(_strip_json_fences(raw_text))

            tactics = [
                MitreTactic(id=str(t["id"]), name=str(t["name"]))
                for t in (parsed.get("mitre_tactics") or [])[:3]
                if isinstance(t, dict) and t.get("id") and t.get("name")
            ]
            techniques = [
                MitreTechnique(id=str(t["id"]), name=str(t["name"]), reason=str(t.get("reason", "")))
                for t in (parsed.get("mitre_techniques") or [])[:4]
                if isinstance(t, dict) and t.get("id") and t.get("name")
            ]
            sigma_rule = str(parsed.get("sigma_rule") or "").strip()
            kql_query = str(parsed.get("kql_query") or "").strip()
            analyst_note = str(parsed.get("analyst_note") or "").strip()

            if not techniques or not sigma_rule:
                return None

            return MitreSigmaResponse(
                engine="gemini",
                mitre_tactics=tactics,
                mitre_techniques=techniques,
                sigma_rule=sigma_rule,
                kql_query=kql_query,
                analyst_note=analyst_note,
            )
    except Exception:
        return None


@router.post("/mitre-sigma", response_model=MitreSigmaResponse)
@limiter.limit(ASSISTANT_RATE_LIMIT)
async def map_mitre_sigma(request: Request, payload: MitreSigmaRequest):
    ai_result = await _call_gemini_structured(payload)
    if ai_result is not None:
        return ai_result
    return _build_fallback(payload)
