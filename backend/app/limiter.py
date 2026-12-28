"""Shared SlowAPI rate limiter that respects Nginx X-Real-IP / X-Forwarded-For headers."""

from fastapi import Request
from slowapi import Limiter

from .config import DEFAULT_RATE_LIMIT


def get_real_client_ip(request: Request) -> str:
    """Extract client IP behind a reverse proxy (Nginx) with safe fallback."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first_ip = forwarded.split(",")[0].strip()
        if first_ip:
            return first_ip
    real_ip = request.headers.get("x-real-ip")
    if real_ip and real_ip.strip():
        return real_ip.strip()
    return request.client.host if request.client else "127.0.0.1"


limiter = Limiter(key_func=get_real_client_ip, default_limits=[DEFAULT_RATE_LIMIT])
