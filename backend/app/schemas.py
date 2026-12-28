from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class UserRegister(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=6, max_length=72)


class UserLogin(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=72)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    username: str
    role: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ThreatAlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    external_id: str
    title: str
    summary: str
    url: str
    source: str
    threat_type: str
    severity: str
    matched_keyword: str
    classification_reason: str
    severity_keyword: str
    severity_reason: str
    recommended_triage: str = ""
    is_bookmarked: bool
    is_sample: bool
    published_at: datetime
    created_at: datetime


class ThreatListResponse(BaseModel):
    items: List[ThreatAlertOut]
    total: int
    page: int
    page_size: int
    mode: str


class SyncStatusResponse(BaseModel):
    mode: str
    last_synced_at: datetime
    feeds_attempted: int
    feeds_succeeded: int
    total_ingested: int
    status_message: str
    new_alerts: int = 0


class BookmarkToggleResponse(BaseModel):
    id: int
    is_bookmarked: bool
    message: str


class TypeCount(BaseModel):
    name: str
    value: int
    color: str


class SeverityCount(BaseModel):
    name: str
    value: int
    color: str


class DailyTrendPoint(BaseModel):
    date: str
    label: str
    total: int
    high: int
    medium: int
    low: int


class SourceCount(BaseModel):
    name: str
    value: int


class AnalyticsResponse(BaseModel):
    total_threats: int
    high_risk: int
    medium_risk: int
    low_risk: int
    bookmarked: int
    active_sources: int
    mode: str
    last_synced_at: Optional[datetime] = None
    by_type: List[TypeCount]
    by_severity: List[SeverityCount]
    trend_7d: List[DailyTrendPoint]
    top_sources: List[SourceCount]
