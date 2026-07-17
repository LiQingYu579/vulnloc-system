from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditEvent, Project

router = APIRouter(prefix="/audit-events", tags=["audit-events"])


@router.get("")
def list_audit_events(project_id: int | None = None, event_type: str | None = None,
                      status: str | None = None, limit: int = Query(50, ge=1, le=200),
                      offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    filters = []
    if project_id is not None: filters.append(AuditEvent.project_id == project_id)
    if event_type: filters.append(AuditEvent.event_type == event_type)
    if status: filters.append(AuditEvent.status == status)
    total = db.scalar(select(func.count(AuditEvent.id)).where(*filters)) or 0
    rows = db.execute(select(AuditEvent, Project.name).outerjoin(Project, Project.id == AuditEvent.project_id)
        .where(*filters).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .offset(offset).limit(limit)).all()
    items = [{"id": e.id, "project_id": e.project_id, "project_name": name, "event_type": e.event_type,
              "action": e.action, "entity_type": e.entity_type, "entity_id": e.entity_id,
              "status": e.status, "summary": e.summary, "context": e.context_json,
              "request_id": e.request_id, "created_at": e.created_at} for e, name in rows]
    return {"total": total, "items": items, "offset": offset, "limit": limit}
