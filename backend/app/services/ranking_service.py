from datetime import datetime
from pathlib import Path
from time import perf_counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Function, Project, RankingTask, RankResult, ScanTask, SourceFile, StaticFinding
from app.rankers.base import RankingCandidate, RankingFinding
from app.rankers.registry import get_ranker

NO_SCAN_WARNING = "未找到成功的 Semgrep 扫描，本次仅使用代码特征评分"


def select_scan_task(db: Session, project_id: int, scan_task_id: int | None, use_static_scan: bool) -> ScanTask | None:
    if not use_static_scan:
        if scan_task_id is not None:
            raise ValueError("不使用静态扫描时不能指定 scan_task_id")
        return None
    if scan_task_id is not None:
        scan = db.get(ScanTask, scan_task_id)
        if not scan or scan.project_id != project_id:
            raise ValueError("scan_task_id 不属于该项目")
        if scan.scan_type != "semgrep" or scan.status != "succeeded":
            raise ValueError("scan_task_id 必须是 succeeded 的 Semgrep 扫描")
        return scan
    return db.scalar(select(ScanTask).where(
        ScanTask.project_id == project_id, ScanTask.scan_type == "semgrep", ScanTask.status == "succeeded"
    ).order_by(ScanTask.created_at.desc(), ScanTask.id.desc()))


def execute_ranking_task(db: Session, project: Project, task: RankingTask, scan: ScanTask | None) -> None:
    started = perf_counter()
    task.status = "running"
    task.started_at = datetime.now()
    db.commit()
    try:
        rows = db.execute(select(Function, SourceFile.file_path).join(SourceFile, SourceFile.id == Function.source_file_id)
                          .where(Function.project_id == project.id).order_by(Function.id)).all()
        findings = [] if scan is None else list(db.scalars(select(StaticFinding).where(
            StaticFinding.scan_task_id == scan.id, StaticFinding.function_id.is_not(None)
        )))
        grouped: dict[int, list[RankingFinding]] = {}
        for finding in findings:
            grouped.setdefault(finding.function_id, []).append(RankingFinding(
                finding.id, finding.rule_id, finding.severity, finding.confidence, finding.category,
                finding.message, finding.cwe, finding.finding_fingerprint,
            ))
        candidates = [RankingCandidate(
            function.id, function.project_id, function.source_file_id, function.name, function.qualified_name,
            function.language, file_path, function.start_line, function.end_line, function.line_count,
            function.code, function.signature, function.code_sha256,
        ) for function, file_path in rows]
        ranker = get_ranker(task.ranker_type)
        output = ranker.rank(candidates, grouped, {"scan_task_id": scan.id if scan else None})
        warnings = list(output.warnings)
        if scan is None: warnings.append(NO_SCAN_WARNING)
        for rank, item in enumerate(output.results, 1):
            db.add(RankResult(
                ranking_task_id=task.id, project_id=project.id, function_id=item.function_id, rank=rank,
                score=item.risk_score, static_evidence_score=item.static_evidence_score,
                dangerous_api_score=item.dangerous_api_score, complexity_score=item.complexity_score,
                size_score=item.size_score, finding_count=item.finding_count,
                dangerous_api_count=item.dangerous_api_count, evidence_json=item.evidence,
            ))
        task.status = "succeeded"
        task.candidate_count = len(candidates)
        task.result_count = len(output.results)
        task.warning_count = len(warnings)
        task.warnings_json = warnings
        task.finished_at = datetime.now()
        task.duration_ms = round((perf_counter() - started) * 1000)
        db.commit()
        db.refresh(task)
    except Exception as exc:
        db.rollback()
        failed = db.get(RankingTask, task.id)
        failed.status = "failed"
        failed.finished_at = datetime.now()
        failed.duration_ms = round((perf_counter() - started) * 1000)
        failed.error_message = str(exc)[:1000]
        db.commit()
        raise
