"""Environment-driven application configuration with safe SQLite dev defaults."""

import logging
import os
import secrets
from pathlib import Path
from typing import List

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
# Load .env from backend/ or repo root if present (never overrides explicit env vars)
load_dotenv(BASE_DIR / ".env")
load_dotenv(BASE_DIR.parent / ".env")

logger = logging.getLogger("cyber_threat_dashboard")

DEFAULT_SQLITE_URL = f"sqlite:///{(BASE_DIR / 'cyber_threats.db').as_posix()}"

RAW_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
DATABASE_URL = RAW_DATABASE_URL or DEFAULT_SQLITE_URL
# Normalize legacy postgres:// scheme for SQLAlchemy 2.x + psycopg3
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

IS_POSTGRES = DATABASE_URL.startswith("postgresql")
IS_SQLITE = DATABASE_URL.startswith("sqlite")

# Refinement 1: JWT Secret Fail-Safe
_ENV_SECRET = os.getenv("SECRET_KEY", "").strip()
if _ENV_SECRET:
    SECRET_KEY = _ENV_SECRET
elif IS_POSTGRES:
    raise RuntimeError(
        "SECRET_KEY environment variable is required when using PostgreSQL (production mode). "
        "Set a strong random SECRET_KEY in your environment or .env file."
    )
else:
    # Local SQLite dev only: ephemeral secret so local Windows runs never break
    SECRET_KEY = secrets.token_urlsafe(48)
    logger.warning(
        "SECRET_KEY not set — using an ephemeral local dev key (SQLite mode only). "
        "Set SECRET_KEY in .env for persistent tokens across restarts."
    )

JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

_RAW_CORS = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173,http://localhost:3000,http://localhost",
)
CORS_ORIGINS: List[str] = [origin.strip() for origin in _RAW_CORS.split(",") if origin.strip()]

SYNC_RATE_LIMIT = os.getenv("SYNC_RATE_LIMIT", "5/minute")
AUTH_RATE_LIMIT = os.getenv("AUTH_RATE_LIMIT", "10/minute")
EXPORT_RATE_LIMIT = os.getenv("EXPORT_RATE_LIMIT", "15/minute")
ASSISTANT_RATE_LIMIT = os.getenv("ASSISTANT_RATE_LIMIT", "20/minute")
DEFAULT_RATE_LIMIT = os.getenv("DEFAULT_RATE_LIMIT", "120/minute")

# Optional Google Gemini API key for live LLM Threat Copilot responses.
# When unset, the assistant gracefully uses grounded local SQLite analysis.
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"

# Disable public Swagger/ReDoc UI by default in PostgreSQL production mode (OWASP A05)
_ENV_DOCS = os.getenv("ENABLE_API_DOCS", "").strip().lower()
ENABLE_API_DOCS = (_ENV_DOCS in ("1", "true", "yes")) if _ENV_DOCS else (not IS_POSTGRES)
