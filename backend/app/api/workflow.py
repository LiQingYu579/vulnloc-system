from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.workflow_service import build_workflow_status

router = APIRouter(tags=["workflow"])


@router.get("/projects/{project_id}/workflow-status")
def workflow_status(project_id: int, db: Session = Depends(get_db)):
    result = build_workflow_status(db, project_id)
    if result is None: raise HTTPException(404, "项目不存在")
    return result
