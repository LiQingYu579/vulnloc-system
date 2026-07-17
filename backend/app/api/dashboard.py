from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (AuditEvent, Function, Project, RankingTask, ReferencePatchPair,
                        ScanTask, SourceFile, StaticFinding)
from app.services.pipeline_loader import get_pa_srank_pipeline_status

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    count = lambda model: db.scalar(select(func.count(model.id))) or 0
    latest = db.scalar(select(func.max(AuditEvent.created_at)))
    pa = get_pa_srank_pipeline_status()
    return {"project_count": count(Project), "source_file_count": count(SourceFile),
            "function_count": count(Function), "scan_count": count(ScanTask),
            "completed_scan_count": db.scalar(select(func.count(ScanTask.id)).where(ScanTask.status == "succeeded")) or 0,
            "finding_count": count(StaticFinding),
            "high_risk_finding_count": db.scalar(select(func.count(StaticFinding.id)).where(
                func.upper(StaticFinding.severity).in_(["ERROR", "HIGH", "CRITICAL"]))) or 0,
            "ranking_task_count": count(RankingTask), "reference_patch_pair_count": count(ReferencePatchPair),
            "latest_activity_at": latest,
            "pa_srank": {"lifecycle_state": pa["lifecycle_state"], "execution_enabled": pa["execution_enabled"]}}


@router.get("/recent-activities")
def recent_activities(limit: int = Query(20, ge=1, le=100), project_id: int | None = None,
                      event_type: str | None = None, status: str | None = None,
                      db: Session = Depends(get_db)):
    filters = []
    if project_id is not None: filters.append(AuditEvent.project_id == project_id)
    if event_type: filters.append(AuditEvent.event_type == event_type)
    if status: filters.append(AuditEvent.status == status)
    rows = db.execute(select(AuditEvent, Project.name).outerjoin(Project, Project.id == AuditEvent.project_id)
        .where(*filters).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(limit)).all()
    return [{"id": event.id, "project_id": event.project_id, "project_name": name,
             "event_type": event.event_type, "action": event.action, "status": event.status,
             "summary": event.summary, "request_id": event.request_id, "created_at": event.created_at}
            for event, name in rows]
