from datetime import datetime
from decimal import Decimal

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, JSON, Numeric, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.database import Base


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Project(TimestampMixin, Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    source_file_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    function_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    original_archive_name: Mapped[str | None] = mapped_column(String(255))
    storage_path: Mapped[str | None] = mapped_column(String(512))

    source_files: Mapped[list["SourceFile"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    functions: Mapped[list["Function"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    scan_tasks: Mapped[list["ScanTask"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    ranking_tasks: Mapped[list["RankingTask"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    audit_events: Mapped[list["AuditEvent"]] = relationship(back_populates="project", passive_deletes=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_project_created", "project_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    entity_type: Mapped[str | None] = mapped_column(String(64))
    entity_id: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    context_json: Mapped[dict | None] = mapped_column(JSON)
    request_id: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False, index=True)

    project: Mapped["Project | None"] = relationship(back_populates="audit_events")


class SourceFile(TimestampMixin, Base):
    __tablename__ = "source_files"
    __table_args__ = (UniqueConstraint("project_id", "file_path", name="uq_source_file_project_path"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    language: Mapped[str] = mapped_column(String(32), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    line_count: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str | None] = mapped_column(Text)

    project: Mapped["Project"] = relationship(back_populates="source_files")
    functions: Mapped[list["Function"]] = relationship(back_populates="source_file", cascade="all, delete-orphan")
    static_findings: Mapped[list["StaticFinding"]] = relationship(back_populates="source_file")


class Function(TimestampMixin, Base):
    __tablename__ = "functions"
    __table_args__ = (
        UniqueConstraint("source_file_id", "start_byte", "end_byte", name="uq_function_source_bytes"),
        Index("ix_functions_source_lines", "source_file_id", "start_line", "end_line"),
        Index("ix_functions_project_name", "project_id", "name"),
        Index("ix_functions_project_qualified_name", "project_id", "qualified_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    source_file_id: Mapped[int] = mapped_column(
        ForeignKey("source_files.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    qualified_name: Mapped[str] = mapped_column(String(512), nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    return_type: Mapped[str | None] = mapped_column(String(255))
    language: Mapped[str] = mapped_column(String(32), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    start_column: Mapped[int] = mapped_column(Integer, nullable=False)
    end_column: Mapped[int] = mapped_column(Integer, nullable=False)
    start_byte: Mapped[int] = mapped_column(Integer, nullable=False)
    end_byte: Mapped[int] = mapped_column(Integer, nullable=False)
    line_count: Mapped[int] = mapped_column(Integer, nullable=False)
    code: Mapped[str] = mapped_column(Text, nullable=False)
    code_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    parse_status: Mapped[str] = mapped_column(String(32), nullable=False, default="extracted")

    project: Mapped["Project"] = relationship(back_populates="functions")
    source_file: Mapped["SourceFile"] = relationship(back_populates="functions")
    static_findings: Mapped[list["StaticFinding"]] = relationship(back_populates="function")
    rank_results: Mapped[list["RankResult"]] = relationship(back_populates="function", cascade="all, delete-orphan")


class ScanTask(TimestampMixin, Base):
    __tablename__ = "scan_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False, default="semgrep")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    rule_source: Mapped[str] = mapped_column(String(255), nullable=False, default="local:cpp-security.yml")
    semgrep_version: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    files_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    mapped_function_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    raw_result_path: Mapped[str | None] = mapped_column(String(512))

    project: Mapped["Project"] = relationship(back_populates="scan_tasks")
    static_findings: Mapped[list["StaticFinding"]] = relationship(
        back_populates="scan_task", cascade="all, delete-orphan"
    )
    ranking_tasks: Mapped[list["RankingTask"]] = relationship(back_populates="scan_task")


class StaticFinding(TimestampMixin, Base):
    __tablename__ = "static_findings"
    __table_args__ = (
        UniqueConstraint("scan_task_id", "finding_fingerprint", name="uq_finding_scan_fingerprint"),
        Index("ix_static_findings_scan_location", "scan_task_id", "file_path", "start_line"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_task_id: Mapped[int] = mapped_column(
        ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    source_file_id: Mapped[int | None] = mapped_column(ForeignKey("source_files.id", ondelete="SET NULL"), index=True)
    function_id: Mapped[int | None] = mapped_column(ForeignKey("functions.id", ondelete="SET NULL"), index=True)
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str | None] = mapped_column(String(64))
    confidence: Mapped[str | None] = mapped_column(String(32))
    cwe: Mapped[str | None] = mapped_column(String(255))
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    start_column: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_column: Mapped[int] = mapped_column(Integer, nullable=False)
    code_snippet: Mapped[str | None] = mapped_column(Text)
    finding_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    metadata_json: Mapped[dict | None] = mapped_column(JSON)

    scan_task: Mapped["ScanTask"] = relationship(back_populates="static_findings")
    source_file: Mapped["SourceFile | None"] = relationship(back_populates="static_findings")
    function: Mapped["Function | None"] = relationship(back_populates="static_findings")


class ReferencePatchPair(TimestampMixin, Base):
    __tablename__ = "reference_patch_pairs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(64), index=True)
    language: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    vulnerable_function_name: Mapped[str] = mapped_column(String(255), nullable=False)
    patched_function_name: Mapped[str] = mapped_column(String(255), nullable=False)
    vulnerable_code: Mapped[str] = mapped_column(Text, nullable=False)
    patched_code: Mapped[str] = mapped_column(Text, nullable=False)
    vulnerable_code_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    patched_code_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    pair_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_reference: Mapped[str | None] = mapped_column(String(1000))
    description: Mapped[str | None] = mapped_column(Text)

    ranking_tasks: Mapped[list["RankingTask"]] = relationship(back_populates="reference_pair")


class RankingTask(TimestampMixin, Base):
    __tablename__ = "ranking_tasks"
    __table_args__ = (Index("ix_ranking_tasks_project_created", "project_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_task_id: Mapped[int | None] = mapped_column(ForeignKey("scan_tasks.id", ondelete="SET NULL"), index=True)
    reference_pair_id: Mapped[int | None] = mapped_column(ForeignKey("reference_patch_pairs.id", ondelete="RESTRICT"), index=True)
    ranker_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ranker_version: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    top_k: Mapped[int] = mapped_column(Integer, nullable=False)
    candidate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warnings_json: Mapped[list | None] = mapped_column(JSON)
    weights_json: Mapped[dict | None] = mapped_column(JSON)
    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    error_message: Mapped[str | None] = mapped_column(Text)
    task_type: Mapped[str | None] = mapped_column(String(64))
    input_protocol_version: Mapped[str | None] = mapped_column(String(64))
    model_name: Mapped[str | None] = mapped_column(String(255))
    model_version: Mapped[str | None] = mapped_column(String(128))
    model_bundle_sha256: Mapped[str | None] = mapped_column(String(64))

    project: Mapped["Project"] = relationship(back_populates="ranking_tasks")
    scan_task: Mapped["ScanTask | None"] = relationship(back_populates="ranking_tasks")
    reference_pair: Mapped["ReferencePatchPair | None"] = relationship(back_populates="ranking_tasks")
    results: Mapped[list["RankResult"]] = relationship(back_populates="ranking_task", cascade="all, delete-orphan")


class RankResult(TimestampMixin, Base):
    __tablename__ = "rank_results"
    __table_args__ = (
        UniqueConstraint("ranking_task_id", "rank", name="uq_rank_result_task_rank"),
        UniqueConstraint("ranking_task_id", "function_id", name="uq_rank_result_task_function"),
        Index("ix_rank_results_project_task_function", "project_id", "ranking_task_id", "function_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ranking_task_id: Mapped[int] = mapped_column(ForeignKey("ranking_tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    function_id: Mapped[int] = mapped_column(ForeignKey("functions.id", ondelete="CASCADE"), nullable=False, index=True)
    rank: Mapped[int] = mapped_column(Integer, nullable=False)
    score: Mapped[Decimal] = mapped_column(Numeric(20, 12), nullable=False)
    static_evidence_score: Mapped[Decimal] = mapped_column(Numeric(8, 6), nullable=False)
    dangerous_api_score: Mapped[Decimal] = mapped_column(Numeric(8, 6), nullable=False)
    complexity_score: Mapped[Decimal] = mapped_column(Numeric(8, 6), nullable=False)
    size_score: Mapped[Decimal] = mapped_column(Numeric(8, 6), nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dangerous_api_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    evidence_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    similarity_fd: Mapped[Decimal | None] = mapped_column(Numeric(12, 8))
    similarity_fp: Mapped[Decimal | None] = mapped_column(Numeric(12, 8))
    directional_margin: Mapped[Decimal | None] = mapped_column(Numeric(12, 8))
    model_score: Mapped[Decimal | None] = mapped_column(Numeric(12, 8))
    removed_fragment_evidence: Mapped[Decimal | None] = mapped_column(Numeric(12, 8))
    added_fragment_evidence: Mapped[Decimal | None] = mapped_column(Numeric(12, 8))

    ranking_task: Mapped["RankingTask"] = relationship(back_populates="results")
    function: Mapped["Function"] = relationship(back_populates="rank_results")
