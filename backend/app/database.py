from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL, IS_SQLITE

if IS_SQLITE:
    engine = create_engine(
        DATABASE_URL,
        connect_args={"check_same_thread": False},
        future=True,
    )
else:
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        future=True,
    )

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    future=True,
)


class Base(DeclarativeBase):
    """Base class for SQLAlchemy ORM models."""


def get_db():
    """Yield a database session per request and ensure cleanup."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create database tables if they do not exist and apply lightweight column upgrades."""
    from sqlalchemy import inspect, text
    from . import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    # Safe idempotent migration for existing SQLite/PostgreSQL databases
    inspector = inspect(engine)
    if "threat_alerts" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("threat_alerts")}
        if "recommended_triage" not in columns:
            with engine.begin() as conn:
                conn.execute(
                    text("ALTER TABLE threat_alerts ADD COLUMN recommended_triage TEXT NOT NULL DEFAULT ''")
                )
