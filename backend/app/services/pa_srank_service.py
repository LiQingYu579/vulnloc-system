from datetime import datetime
from decimal import Decimal
from time import perf_counter

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Project, RankingTask, RankResult, ReferencePatchPair
from app.services.pa_srank_protocol import PASRankInputBuildResult


class PASRankRuntimeUnavailable(RuntimeError):
    pass


def call_runtime(build: PASRankInputBuildResult, task_type: str, top_k: int) -> list[dict]:
    protocol = build.protocol
    payload = {
        "fd_code": protocol.reference_pair.vulnerable_code,
        "fp_code": protocol.reference_pair.patched_code,
        "candidates": [
            {
                "candidate_id": str(candidate.function_id),
                "code": candidate.code,
                "function_name": candidate.name,
                "file_path": candidate.file_path,
            }
            for candidate in protocol.candidates
        ],
        "task_type": task_type,
        "top_k": top_k,
    }
    try:
        response = httpx.post(
            f"{settings.pasrank_runtime_url.rstrip('/')}/rank",
            json=payload,
            timeout=settings.pasrank_runtime_timeout_seconds,
        )
        response.raise_for_status()
        rows = response.json()
        if not isinstance(rows, list):
            raise ValueError("runtime response is not a list")
        return rows
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise PASRankRuntimeUnavailable("PA-SRank runtime is unavailable") from exc


def execute_pa_srank_task(
    db: Session,
    project: Project,
    pair: ReferencePatchPair,
    build: PASRankInputBuildResult,
    task_type: str,
    top_k: int,
) -> RankingTask:
    task = RankingTask(
        project_id=project.id, reference_pair_id=pair.id, ranker_type="pa-srank",
        ranker_version="1.0.0", status="running", top_k=top_k,
        candidate_count=build.compatible_candidate_count, warnings_json=build.validation_warnings,
        warning_count=len(build.validation_warnings), task_type=task_type,
        input_protocol_version="pa-srank-input-v1", model_name="PA-SRank MegaVul", model_version="1.0.0",
        started_at=datetime.now(),
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    started = perf_counter()
    try:
        rows = call_runtime(build, task_type, top_k)
        valid_ids = {candidate.function_id for candidate in build.protocol.candidates}
        seen = set()
        for row in rows:
            function_id = int(row["candidate_id"])
            if function_id not in valid_ids or function_id in seen:
                raise PASRankRuntimeUnavailable("PA-SRank runtime returned an invalid candidate mapping")
            seen.add(function_id)
            db.add(RankResult(
                ranking_task_id=task.id, project_id=project.id, function_id=function_id,
                rank=int(row["rank"]), score=Decimal(str(row["score"])),
                static_evidence_score=Decimal("0"), dangerous_api_score=Decimal("0"),
                complexity_score=Decimal("0"), size_score=Decimal("0"), finding_count=0, dangerous_api_count=0,
                similarity_fd=Decimal(str(row["fd_similarity"])), similarity_fp=Decimal(str(row["fp_similarity"])),
                directional_margin=Decimal(str(row["directional_difference"])), model_score=Decimal(str(row["score"])),
                removed_fragment_evidence=Decimal(str(row["removed_fragment_evidence"])),
                added_fragment_evidence=Decimal(str(row["added_fragment_evidence"])),
                evidence_json={
                    "score_semantics": "ranking-score-not-probability",
                    "fd_similarity": row["fd_similarity"], "fp_similarity": row["fp_similarity"],
                    "directional_difference": row["directional_difference"],
                    "removed_fragment_evidence": row["removed_fragment_evidence"],
                    "added_fragment_evidence": row["added_fragment_evidence"],
                },
            ))
        task.result_count = len(rows)
        task.status = "succeeded"
        task.finished_at = datetime.now()
        task.duration_ms = int((perf_counter() - started) * 1000)
        db.commit()
        db.refresh(task)
        return task
    except Exception as exc:
        db.rollback()
        task = db.get(RankingTask, task.id)
        task.status = "failed"
        task.error_message = "PA-SRank runtime is unavailable" if isinstance(exc, PASRankRuntimeUnavailable) else "PA-SRank ranking failed"
        task.finished_at = datetime.now()
        task.duration_ms = int((perf_counter() - started) * 1000)
        db.commit()
        raise

