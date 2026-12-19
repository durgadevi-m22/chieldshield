"""Pydantic request validation schemas for CHILDSHIELD API."""
from __future__ import annotations

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(..., pattern="^(citizen|authority|ngo)$")
    department_or_title: str = Field(default="", max_length=140)
    jurisdiction_state: str = Field(default="", max_length=80)
    jurisdiction_district: str = Field(default="", max_length=80)
    ngo_id: int | None = None


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)


class TrackRequest(BaseModel):
    complaint_id: str = Field(..., min_length=4, max_length=40)
    tracking_code: str = Field(..., min_length=4, max_length=24)


class StatusUpdateRequest(BaseModel):
    new_status: str
    priority: str | None = None
    verified_by_authority: bool | None = None
    public_note: str = Field(default="", max_length=500)
    internal_note: str = Field(default="", max_length=1000)


class AssignCaseRequest(BaseModel):
    authority_user_id: int | None = None
    ngo_id: int | None = None
    assignment_notes: str = Field(default="", max_length=500)


class NgoNoteRequest(BaseModel):
    intervention_progress: str = Field(..., min_length=3, max_length=1000)
    public_update: str = Field(default="", max_length=400)


class DuplicateReviewRequest(BaseModel):
    review_status: str = Field(..., pattern="^(pending|confirmed_duplicate|dismissed)$")


class UserAdminUpdateRequest(BaseModel):
    approval_status: str | None = Field(default=None, pattern="^(pending|approved|suspended)$")
    role: str | None = Field(default=None, pattern="^(citizen|authority|ngo|admin)$")
    ngo_id: int | None = None


class CategoryCreateRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=100)
    description: str = Field(default="", max_length=300)
    risk_baseline: str = Field(default="Medium", pattern="^(Low|Medium|High)$")


class CategoryUpdateRequest(BaseModel):
    is_active: bool | None = None
    risk_baseline: str | None = Field(default=None, pattern="^(Low|Medium|High)$")
    description: str | None = Field(default=None, max_length=300)
