from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (Function, Project, RankResult, RankingTask, ReferencePatchPair,
                        ScanTask, SourceFile, StaticFinding)
from app.services.pipeline_loader import get_pa_srank_pipeline_status

LIMITATIONS = [
    "Semgrep 规则命中可能存在误报或漏报，仅作为辅助静态证据。",
    "SimpleRiskRanker 的 risk_score 是相对风险排序分数，不是漏洞概率。",
    "分析结果用于辅助安全审计，不能替代人工确认。",
]


def build_project_report(db: Session, project_id: int) -> dict | None:
    project = db.get(Project, project_id)
    if project is None:
        return None
    latest_scan = db.scalar(select(ScanTask).where(ScanTask.project_id == project_id)
                            .order_by(ScanTask.created_at.desc(), ScanTask.id.desc()))
    latest_ranking = db.scalar(select(RankingTask).where(RankingTask.project_id == project_id)
                               .order_by(RankingTask.created_at.desc(), RankingTask.id.desc()))
    findings_filter = [StaticFinding.project_id == project_id]
    if latest_scan:
        findings_filter = [StaticFinding.scan_task_id == latest_scan.id]
    severity_rows = db.execute(select(StaticFinding.severity, func.count(StaticFinding.id))
                               .where(*findings_filter).group_by(StaticFinding.severity)).all()
    finding_rows = db.execute(select(StaticFinding, Function.name)
        .outerjoin(Function, Function.id == StaticFinding.function_id).where(*findings_filter)
        .order_by(StaticFinding.created_at.desc(), StaticFinding.id.desc()).limit(20)).all()
    ranked_rows = []
    if latest_ranking:
        ranked_rows = db.execute(select(RankResult, Function, SourceFile.file_path)
            .join(Function, Function.id == RankResult.function_id)
            .join(SourceFile, SourceFile.id == Function.source_file_id)
            .where(RankResult.ranking_task_id == latest_ranking.id)
            .order_by(RankResult.rank).limit(20)).all()
    warnings = list(latest_ranking.warnings_json or []) if latest_ranking else []
    return {
        "generated_at": datetime.now(), "app_version": settings.app_version,
        "project": {"id": project.id, "name": project.name, "description": project.description,
                    "created_at": project.created_at},
        "source_summary": {"source_file_count": project.source_file_count,
                           "total_size_bytes": db.scalar(select(func.coalesce(func.sum(SourceFile.size_bytes), 0))
                                                         .where(SourceFile.project_id == project_id)) or 0},
        "function_summary": {"function_count": project.function_count},
        "scan_summary": ({"id": latest_scan.id, "status": latest_scan.status,
                          "files_scanned": latest_scan.files_scanned, "finding_count": latest_scan.finding_count,
                          "duration_ms": latest_scan.duration_ms} if latest_scan else None),
        "severity_summary": {severity: count for severity, count in severity_rows},
        "top_findings": [{"finding_id": finding.id, "severity": finding.severity, "rule_id": finding.rule_id,
                          "message": finding.message, "file_path": finding.file_path, "function_name": function_name,
                          "start_line": finding.start_line, "end_line": finding.end_line,
                          "confidence": finding.confidence} for finding, function_name in finding_rows],
        "ranking_summary": ({"id": latest_ranking.id, "status": latest_ranking.status,
                             "ranker_type": latest_ranking.ranker_type, "result_count": latest_ranking.result_count}
                            if latest_ranking else None),
        "top_ranked_functions": [{"rank": result.rank, "function_id": function.id,
            "function_name": function.name, "file_path": file_path, "risk_score": float(result.score),
            "static_evidence_score": float(result.static_evidence_score),
            "dangerous_api_score": float(result.dangerous_api_score),
            "complexity_score": float(result.complexity_score), "size_score": float(result.size_score),
            "explanation": result.evidence_json} for result, function, file_path in ranked_rows],
        "reference_patch_pair_summary": {"count": db.scalar(select(func.count(ReferencePatchPair.id))) or 0,
                                         "used_pair_id": latest_ranking.reference_pair_id if latest_ranking else None},
        "pa_srank_pipeline_status": get_pa_srank_pipeline_status(),
        "limitations": LIMITATIONS, "warnings": warnings,
    }
