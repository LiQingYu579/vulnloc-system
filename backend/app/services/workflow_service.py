from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditEvent, Project, RankingTask, ReferencePatchPair, ScanTask
from app.services.pipeline_loader import get_pa_srank_pipeline_status


def build_workflow_status(db: Session, project_id: int) -> dict | None:
    project = db.get(Project, project_id)
    if project is None:
        return None
    latest_scan = db.scalar(select(ScanTask).where(ScanTask.project_id == project_id)
                            .order_by(ScanTask.created_at.desc(), ScanTask.id.desc()))
    latest_ranking = db.scalar(select(RankingTask).where(RankingTask.project_id == project_id)
                               .order_by(RankingTask.created_at.desc(), RankingTask.id.desc()))
    pa_validated = bool(db.scalar(select(func.count(AuditEvent.id)).where(
        AuditEvent.project_id == project_id, AuditEvent.event_type == "pa_srank",
        AuditEvent.action == "validate_input", AuditEvent.status == "validated")))
    reference_pair_exists = bool(db.scalar(select(func.count(ReferencePatchPair.id))))
    pa_ranking_ok = bool(db.scalar(select(func.count(RankingTask.id)).where(
        RankingTask.project_id == project_id, RankingTask.ranker_type == "pa-srank",
        RankingTask.status == "succeeded")))
    pipeline_status = get_pa_srank_pipeline_status()
    scan_ok = bool(latest_scan and latest_scan.status == "succeeded")
    ranking_ok = bool(latest_ranking and latest_ranking.status == "succeeded")
    steps = [
        {"key": "project_created", "label": "项目已创建", "status": "completed"},
        {"key": "source_uploaded", "label": "源码已上传", "status": "completed" if project.source_file_count else "ready"},
        {"key": "functions_extracted", "label": "函数已提取", "status": "completed" if project.function_count else ("ready" if project.source_file_count else "pending")},
        {"key": "scan_completed", "label": "静态分析已完成", "status": "completed" if scan_ok else ("failed" if latest_scan and latest_scan.status == "failed" else ("ready" if project.function_count else "pending"))},
        {"key": "ranking_completed", "label": "风险排序已生成", "status": "completed" if ranking_ok else ("failed" if latest_ranking and latest_ranking.status == "failed" else ("ready" if project.function_count else "pending"))},
        {"key": "report_available", "label": "分析报告可查看", "status": "completed" if ranking_ok else "pending"},
        {"key": "reference_pair_selected", "label": "参考补丁对已选择", "status": "completed" if reference_pair_exists else "ready"},
        {"key": "pa_input_validated", "label": "PA-SRank 输入已验证", "status": "completed" if pa_validated else "ready"},
        {"key": "pa_ranking_completed", "label": "PA-SRank 排序已完成", "status": "completed" if pa_ranking_ok else ("ready" if pa_validated and pipeline_status["execution_enabled"] else "pending")},
    ]
    if not project.source_file_count:
        action = {"key": "upload_source", "label": "上传源码 ZIP", "route": f"/projects/{project_id}#upload"}
    elif not project.function_count:
        action = {"key": "extract_functions", "label": "提取函数", "route": f"/projects/{project_id}?action=extract"}
    elif not scan_ok:
        action = {"key": "run_scan", "label": "重新执行静态分析" if latest_scan and latest_scan.status == "failed" else "执行静态分析", "route": f"/projects/{project_id}?action=scan"}
    elif not ranking_ok:
        action = {"key": "run_ranking", "label": "生成风险排序", "route": f"/projects/{project_id}?action=ranking"}
    elif ranking_ok:
        action = {"key": "view_report", "label": "查看分析报告", "route": f"/projects/{project_id}/report"}
    completed = sum(step["status"] == "completed" for step in steps)
    current = next((step["key"] for step in steps if step["status"] in {"ready", "failed"}), steps[-1]["key"])
    if pipeline_status["execution_enabled"] and pipeline_status["lifecycle_state"] == "ready":
        note = f"流程完成比例不是安全评分；PA-SRank MegaVul {pipeline_status['pipeline_version']}已就绪，可执行漏洞函数定位和补丁函数定位。"
    elif pipeline_status["lifecycle_state"] == "research_not_frozen":
        note = "流程完成比例不是安全评分；PA-SRank 尚未冻结，当前不可执行正式排序。"
    else:
        note = "流程完成比例不是安全评分；PA-SRank 运行时当前不可用，正式排序暂不可执行。"
    return {"project_id": project_id, "current_step": current,
            "progress_percent": round(completed / len(steps) * 100), "steps": steps,
            "recommended_action": action,
            "pipeline_status": pipeline_status,
            "note": note}
