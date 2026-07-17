import hashlib
import json
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Function, Project, ReferencePatchPair, SourceFile

PROTOCOL_VERSION = "pa-srank-input-v1"
OUTPUT_PROTOCOL_VERSION = "pa-srank-output-v1"
TaskType = Literal["vulnerability", "patch"]


class PASRankReference(BaseModel):
    pair_id: int
    language: str
    vulnerable_code: str
    patched_code: str
    vulnerable_code_sha256: str
    patched_code_sha256: str


class PASRankCandidate(BaseModel):
    function_id: int
    project_id: int
    language: str
    file_path: str
    name: str
    qualified_name: str
    start_line: int
    end_line: int
    code: str
    code_sha256: str


class PASRankInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    protocol_version: Literal["pa-srank-input-v1"] = PROTOCOL_VERSION
    task_type: TaskType
    reference_pair: PASRankReference
    candidates: list[PASRankCandidate]


class PASRankOutputResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    candidate_id: str
    rank: int
    score: float
    target_similarity: float
    opposite_similarity: float
    directional_difference: float
    removed_fragment_evidence: float
    added_fragment_evidence: float
    semantic_rerank_score: float | None = None


class PASRankOutput(BaseModel):
    """Frozen response shape. Scores are ranking values, never probabilities."""
    model_config = ConfigDict(extra="forbid")
    protocol_version: Literal["pa-srank-output-v1"] = OUTPUT_PROTOCOL_VERSION
    pipeline_version: str
    task_type: TaskType
    candidate_count: int
    top_k: int
    results: list[PASRankOutputResult]
    warnings: list[str]


@dataclass(frozen=True)
class PASRankInputBuildResult:
    protocol: PASRankInput
    total_function_count: int
    compatible_candidate_count: int
    skipped_incompatible_count: int
    skipped_empty_code_count: int
    validation_warnings: list[str]


def build_pa_srank_input_with_stats(
    db: Session,
    project: Project,
    pair: ReferencePatchPair,
    task_type: TaskType,
) -> PASRankInputBuildResult:
    task_type = {
        "vulnerability_localization": "vulnerability",
        "patch_localization": "patch",
    }.get(task_type, task_type)
    rows = db.execute(
        select(Function, SourceFile.file_path)
        .join(SourceFile, SourceFile.id == Function.source_file_id)
        .where(Function.project_id == project.id)
        .order_by(Function.id)
    ).all()
    candidates: list[PASRankCandidate] = []
    validation_warnings: list[str] = []
    skipped_incompatible_count = 0
    skipped_empty_code_count = 0

    for function, file_path in rows:
        # Function.language is the parser's actual language decision. This is
        # intentionally independent from SourceFile.language (for example Header).
        if function.language not in {"C", "C++"}:
            skipped_incompatible_count += 1
            validation_warnings.append(
                f"函数 {function.id} 的解析语言无法可靠判断，已跳过"
            )
            continue
        if function.language != pair.language:
            skipped_incompatible_count += 1
            continue
        if not function.code or not function.code.strip() or not function.code_sha256:
            skipped_empty_code_count += 1
            validation_warnings.append(f"函数 {function.id} 缺少代码或代码哈希，已跳过")
            continue
        if hashlib.sha256(function.code.encode("utf-8")).hexdigest() != function.code_sha256:
            raise ValueError(f"候选函数 {function.id} 的代码哈希校验失败")
        candidates.append(
            PASRankCandidate(
                function_id=function.id,
                project_id=project.id,
                language=function.language,
                file_path=file_path.replace("\\", "/"),
                name=function.name,
                qualified_name=function.qualified_name,
                start_line=function.start_line,
                end_line=function.end_line,
                code=function.code,
                code_sha256=function.code_sha256,
            )
        )

    if not candidates:
        raise ValueError("目标项目中没有与参考补丁对语言兼容的候选函数")

    protocol = PASRankInput(
        task_type=task_type,
        reference_pair=PASRankReference(
            pair_id=pair.id,
            language=pair.language,
            vulnerable_code=pair.vulnerable_code,
            patched_code=pair.patched_code,
            vulnerable_code_sha256=pair.vulnerable_code_sha256,
            patched_code_sha256=pair.patched_code_sha256,
        ),
        candidates=candidates,
    )
    return PASRankInputBuildResult(
        protocol=protocol,
        total_function_count=len(rows),
        compatible_candidate_count=len(candidates),
        skipped_incompatible_count=skipped_incompatible_count,
        skipped_empty_code_count=skipped_empty_code_count,
        validation_warnings=validation_warnings,
    )


def build_pa_srank_input(
    db: Session, project: Project, pair: ReferencePatchPair, task_type: TaskType
) -> PASRankInput:
    return build_pa_srank_input_with_stats(db, project, pair, task_type).protocol


def serialize_pa_srank_input(data:PASRankInput)->str:
    return json.dumps(data.model_dump(),ensure_ascii=False,sort_keys=True,indent=2)
