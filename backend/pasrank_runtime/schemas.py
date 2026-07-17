from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field, root_validator, validator


MAX_CANDIDATES = 1000
MAX_CODE_CHARS = 200_000
MAX_TOTAL_CODE_CHARS = 20_000_000


class Candidate(BaseModel):
    candidate_id: str = Field(..., min_length=1, max_length=128)
    code: str = Field(..., min_length=1, max_length=MAX_CODE_CHARS)
    function_name: Optional[str] = Field(None, max_length=512)
    file_path: Optional[str] = Field(None, max_length=1024)

    class Config:
        extra = "forbid"

    @validator("candidate_id", "code")
    def reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value


class RankRequest(BaseModel):
    fd_code: str = Field(..., min_length=1, max_length=MAX_CODE_CHARS)
    fp_code: str = Field(..., min_length=1, max_length=MAX_CODE_CHARS)
    candidates: List[Candidate] = Field(..., min_items=1, max_items=MAX_CANDIDATES)
    task_type: Literal["vulnerability", "patch"]
    top_k: int = Field(10, ge=1, le=MAX_CANDIDATES)

    class Config:
        extra = "forbid"

    @root_validator
    def validate_candidates(cls, values):
        candidates = values.get("candidates") or []
        ids = [candidate.candidate_id for candidate in candidates]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate candidate_id is not allowed")
        total_chars = len(values.get("fd_code") or "") + len(values.get("fp_code") or "")
        total_chars += sum(len(candidate.code) for candidate in candidates)
        if total_chars > MAX_TOTAL_CODE_CHARS:
            raise ValueError("total code length exceeds the runtime limit")
        return values


class RankResult(BaseModel):
    candidate_id: str
    rank: int
    score: float
    fd_similarity: float
    fp_similarity: float
    directional_difference: float
    removed_fragment_evidence: float
    added_fragment_evidence: float
    target_similarity: Optional[float] = None
    opposite_similarity: Optional[float] = None
    score_components: Optional[Dict[str, float]] = None
    function_name: Optional[str] = None
    file_path: Optional[str] = None


class Metadata(BaseModel):
    name: str
    display_name: str
    version: str
    profile: str
    status: str
    runtime: str
    score_semantics: str
    supported_tasks: List[str]
    input_protocol: str
    output_protocol: str
    smoke_test_passed: bool
