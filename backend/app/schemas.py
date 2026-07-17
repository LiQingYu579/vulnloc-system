from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class HealthResponse(BaseModel):
    status: str
    service: str


class ProjectCreate(BaseModel):
    name: str = Field(max_length=255)
    description: str | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("项目名称不能为空")
        return value


class ProjectRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None
    source_file_count: int
    function_count: int
    created_at: datetime
    updated_at: datetime


class ProjectDetail(ProjectRead):
    original_archive_name: str | None


class SourceFileRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    file_path: str
    language: str
    size_bytes: int
    line_count: int
    sha256: str
    created_at: datetime


class UploadResult(BaseModel):
    project_id: int
    archive_name: str
    source_file_count: int
    warnings: list[str] = Field(default_factory=list)


class FunctionListItem(BaseModel):
    id: int
    name: str
    qualified_name: str
    signature: str
    language: str
    file_path: str
    start_line: int
    end_line: int
    line_count: int
    code_sha256: str
    parse_status: str


class FunctionRead(FunctionListItem):
    project_id: int
    source_file_id: int


class FunctionDetail(FunctionRead):
    return_type: str | None
    start_column: int
    end_column: int
    start_byte: int
    end_byte: int
    code: str
    created_at: datetime


class FunctionListResponse(BaseModel):
    total: int
    items: list[FunctionListItem]
    skip: int
    limit: int


class FunctionExtractionResult(BaseModel):
    project_id: int
    source_file_count: int
    parsed_file_count: int
    skipped_file_count: int
    function_count: int
    warning_count: int
    warnings: list[str]
    duration_ms: int


class ScanTaskRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    scan_type: str
    status: str
    rule_source: str
    semgrep_version: str | None
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    files_scanned: int
    finding_count: int
    mapped_function_count: int
    warning_count: int
    error_message: str | None
    created_at: datetime
    updated_at: datetime


class SemgrepScanResult(ScanTaskRead):
    warnings: list[str] = Field(default_factory=list)


class ScanTaskListResponse(BaseModel):
    total: int
    items: list[ScanTaskRead]
    skip: int
    limit: int


class StaticFindingListItem(BaseModel):
    id: int
    rule_id: str
    message: str
    severity: str
    category: str | None
    confidence: str | None
    cwe: str | None
    file_path: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    function_id: int | None
    function_name: str | None
    finding_fingerprint: str


class StaticFindingDetail(StaticFindingListItem):
    scan_task_id: int
    project_id: int
    source_file_id: int | None
    code_snippet: str | None
    metadata: dict | None
    scan_task: ScanTaskRead


class StaticFindingListResponse(BaseModel):
    total: int
    items: list[StaticFindingListItem]
    skip: int
    limit: int


class RankerInfo(BaseModel):
    ranker_type: str
    version: str
    display_name: str
    available: bool
    unavailable_reason: str | None


class RankingCreate(BaseModel):
    scan_task_id: int | None = Field(default=None, ge=1)
    top_k: int = Field(default=20, ge=1, le=200)
    use_static_scan: bool = True


class RankingTaskRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    scan_task_id: int | None
    reference_pair_id: int | None
    reference_patch_pair: str | None = None
    ranker_type: str
    ranker_version: str
    status: str
    top_k: int
    candidate_count: int
    result_count: int
    warning_count: int
    warnings: list[str] = Field(default_factory=list)
    weights: dict = Field(default_factory=dict)
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    error_message: str | None
    task_type: str | None
    input_protocol_version: str | None
    model_name: str | None
    model_version: str | None
    model_bundle_sha256: str | None
    created_at: datetime
    updated_at: datetime


class RankingTaskListResponse(BaseModel):
    total: int
    items: list[RankingTaskRead]
    skip: int
    limit: int


class RankResultListItem(BaseModel):
    id: int
    ranking_task_id: int
    function_id: int
    rank: int
    score: float
    static_evidence_score: float
    dangerous_api_score: float
    complexity_score: float
    size_score: float
    finding_count: int
    dangerous_api_count: int
    function_name: str
    qualified_name: str
    language: str
    file_path: str
    start_line: int
    end_line: int
    similarity_fd: float | None = None
    similarity_fp: float | None = None
    directional_margin: float | None = None
    fd_similarity: float | None = None
    fp_similarity: float | None = None
    directional_difference: float | None = None
    model_score: float | None = None
    removed_fragment_evidence: float | None = None
    added_fragment_evidence: float | None = None
    evidence: dict = Field(default_factory=dict)


class RankResultListResponse(BaseModel):
    total: int
    items: list[RankResultListItem]
    skip: int
    limit: int


class RankResultDetail(RankResultListItem):
    project_id: int
    source_file_id: int
    signature: str
    code: str
    evidence: dict
    ranking_task: RankingTaskRead


class RankingExecutionResponse(BaseModel):
    task: RankingTaskRead
    top_results: list[RankResultListItem]


class ReferencePatchPairCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    cve_id: str | None = Field(default=None, max_length=64)
    language: Literal["C", "C++"]
    vulnerable_function_name: str = Field(min_length=1, max_length=255)
    patched_function_name: str = Field(min_length=1, max_length=255)
    vulnerable_code: str = Field(min_length=1)
    patched_code: str = Field(min_length=1)
    source_type: Literal["manual", "cvefixes", "imported-json"] = "manual"
    source_reference: str | None = Field(default=None, max_length=1000)
    description: str | None = None


class ReferencePatchPairUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = None
    cve_id: str | None = Field(default=None, max_length=64)
    source_reference: str | None = Field(default=None, max_length=1000)


class ReferencePatchPairRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    cve_id: str | None
    language: str
    vulnerable_function_name: str
    patched_function_name: str
    vulnerable_code_sha256: str
    patched_code_sha256: str
    pair_sha256: str
    source_type: str
    source_reference: str | None
    description: str | None
    created_at: datetime
    updated_at: datetime


class ReferencePatchPairDetail(ReferencePatchPairRead):
    vulnerable_code: str
    patched_code: str


class ReferencePatchPairListResponse(BaseModel):
    total: int
    items: list[ReferencePatchPairRead]
    skip: int
    limit: int


class ReferencePatchPairImportItem(ReferencePatchPairCreate):
    source_type: Literal["imported-json"] = "imported-json"


class ReferencePatchPairImportRequest(BaseModel):
    items: list[ReferencePatchPairImportItem] = Field(min_length=1)


class ReferencePatchPairImportResult(BaseModel):
    index: int
    success: bool
    pair_id: int | None = None
    error: str | None = None


class ReferencePatchPairImportResponse(BaseModel):
    total: int
    succeeded: int
    failed: int
    items: list[ReferencePatchPairImportResult]


class PASRankRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    reference_patch_pair_id: int = Field(ge=1)
    task_type: Literal["vulnerability", "patch"]
    top_k: int = Field(default=20, ge=1, le=200)

    @model_validator(mode="before")
    @classmethod
    def accept_legacy_reference_pair_id(cls, value):
        if isinstance(value, dict) and "reference_patch_pair_id" not in value and "reference_pair_id" in value:
            value = {**value, "reference_patch_pair_id": value["reference_pair_id"]}
        return value

    @field_validator("task_type", mode="before")
    @classmethod
    def normalize_task_type(cls, value: str) -> str:
        return {
            "vulnerability_localization": "vulnerability",
            "patch_localization": "patch",
        }.get(value, value)

    @property
    def reference_pair_id(self) -> int:
        return self.reference_patch_pair_id


class PASRankFeatureStatus(BaseModel):
    name: str
    status: Literal["planned", "available", "disabled"]


class PASRankPipelineStatus(BaseModel):
    pipeline_type: Literal["pa-srank"] = "pa-srank"
    display_name: str
    available: bool
    lifecycle_state: Literal["research_not_frozen", "not_installed", "validation_failed", "ready"]
    execution_enabled: bool
    pipeline_version: str | None
    input_protocol_version: str | None
    output_protocol_version: str | None
    supported_task_types: list[str]
    enabled_features: list[PASRankFeatureStatus]
    disabled_features: list[PASRankFeatureStatus]
    active_profile: str | None
    unavailable_reason: str | None
    errors: list[str]
    warnings: list[str]
    checked_at: datetime
    deprecated: bool = False
    replacement: str | None = None


class PASRankValidationResponse(BaseModel):
    total_function_count: int
    compatible_candidate_count: int
    skipped_incompatible_count: int
    skipped_empty_code_count: int
    reference_pair_summary: ReferencePatchPairRead
    task_type: Literal["vulnerability", "patch"]
    input_protocol_version: str
    output_protocol_version: str
    pipeline_status: PASRankPipelineStatus
    validation_errors: list[str]
    validation_warnings: list[str]
    debug_input: dict | None = None


class AuditEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int | None
    project_name: str | None = None
    event_type: str
    action: str
    entity_type: str | None
    entity_id: int | None
    status: str
    summary: str
    context: dict | None = None
    request_id: str | None
    created_at: datetime


class AuditEventListResponse(BaseModel):
    total: int
    items: list[AuditEventRead]
    offset: int
    limit: int
