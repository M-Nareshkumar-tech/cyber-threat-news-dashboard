from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from .config import CORS_ORIGINS, ENABLE_API_DOCS, IS_POSTGRES
from .database import SessionLocal, init_db
from .limiter import limiter
from .routers import (
    alert_rules,
    analytics,
    assistant,
    auth,
    bookmarks,
    enrichment,
    export,
    feeds,
    mitre,
    stack,
)
from .services.rss_parser import seed_sample_if_empty, sync_feeds
from .services.security_audit import log_security_event


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        try:
            sync_feeds(db)
        except Exception:
            seed_sample_if_empty(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="Cyber Threat News Dashboard API",
    description=(
        "Enterprise-ready public RSS cybersecurity threat intelligence platform with "
        "JWT authentication, per-user bookmarks, PostgreSQL/SQLite support, API rate limiting, "
        "explainable classification, analytics, and CSV/STIX 2.1 export. Built by Naresh Kumar M."
    ),
    version="3.0.0",
    lifespan=lifespan,
    docs_url="/docs" if ENABLE_API_DOCS else None,
    redoc_url="/redoc" if ENABLE_API_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_API_DOCS else None,
)


# OWASP A05: HTTP Security Headers Middleware
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), geolocation=(), microphone=(self)"
    )
    if IS_POSTGRES or request.headers.get("x-forwarded-proto") == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


# Attach SlowAPI rate limiter
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    db = SessionLocal()
    try:
        log_security_event(
            db,
            event_type="rate_limit_exceeded",
            severity="warn",
            request=request,
            detail=f"Exceeded limit: {exc.detail}",
        )
    finally:
        db.close()
    return JSONResponse(
        status_code=429,
        content={
            "detail": f"Rate limit exceeded ({exc.detail}). Please slow down and try again shortly."
        },
    )


app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(assistant.router)
app.include_router(mitre.router)
app.include_router(stack.router)
app.include_router(alert_rules.router)
app.include_router(enrichment.router)
app.include_router(feeds.router)
app.include_router(bookmarks.router)
app.include_router(analytics.router)
app.include_router(export.router)


@app.get("/api/health", tags=["health"])
def health_check():
    return {
        "status": "ok",
        "service": "Cyber Threat News Dashboard API",
        "version": "3.0.0",
        "database": "postgresql" if IS_POSTGRES else "sqlite",
        "author": "Naresh Kumar M",
    }
