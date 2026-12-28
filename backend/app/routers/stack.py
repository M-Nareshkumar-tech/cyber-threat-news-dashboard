"""Per-user tech stack persistence router for My Stack Exposure Matcher."""

import json
from typing import List

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User, UserStack
from ..security import get_current_user

router = APIRouter(prefix="/api/stack", tags=["stack"])


class StackPayload(BaseModel):
    items: List[str] = Field(default_factory=list, max_length=40)


class StackResponse(BaseModel):
    items: List[str]


def _normalize_items(items: List[str]) -> List[str]:
    seen = set()
    cleaned: List[str] = []
    for raw in items:
        val = (raw or "").strip()
        if not val or len(val) > 40:
            continue
        key = val.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(val)
    return cleaned[:40]


@router.get("", response_model=StackResponse)
def get_user_stack(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.query(UserStack).filter(UserStack.user_id == current_user.id).first()
    if not row:
        return StackResponse(items=[])
    try:
        items = json.loads(row.items_json)
        if not isinstance(items, list):
            items = []
    except (ValueError, TypeError):
        items = []
    return StackResponse(items=_normalize_items([str(i) for i in items]))


@router.put("", response_model=StackResponse)
def save_user_stack(
    payload: StackPayload,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cleaned = _normalize_items(payload.items)
    serialized = json.dumps(cleaned)

    row = db.query(UserStack).filter(UserStack.user_id == current_user.id).first()
    if not row:
        row = UserStack(user_id=current_user.id, items_json=serialized)
        db.add(row)
    else:
        row.items_json = serialized
    db.commit()
    return StackResponse(items=cleaned)
