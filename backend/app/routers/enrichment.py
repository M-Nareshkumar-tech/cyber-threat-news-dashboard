"""Official CISA KEV & FIRST.org EPSS CVE Enrichment API router."""

from typing import List

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..config import DEFAULT_RATE_LIMIT
from ..limiter import limiter
from ..services.kev_epss import enrich_cve, get_kev_summary, match_kev_ids

router = APIRouter(prefix="/api/enrichment", tags=["enrichment"])


class KevMatchRequest(BaseModel):
    cve_ids: List[str] = Field(default_factory=list, max_length=500)


@router.get("/kev/summary")
@limiter.limit(DEFAULT_RATE_LIMIT)
def kev_catalog_summary(request: Request):
    return get_kev_summary()


@router.post("/kev/match")
@limiter.limit(DEFAULT_RATE_LIMIT)
def kev_batch_match(request: Request, payload: KevMatchRequest):
    return match_kev_ids(payload.cve_ids)


@router.get("/cve/{cve_id}")
@limiter.limit("60/minute")
def get_cve_enrichment(request: Request, cve_id: str):
    try:
        return enrich_cve(cve_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
