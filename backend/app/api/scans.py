from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Function, Project, ScanTask, StaticFinding
from app.schemas import (ScanTaskListResponse, ScanTaskRead, SemgrepScanResult,
    StaticFindingDetail, StaticFindingListItem, StaticFindingListResponse)
from app.services.semgrep_runner import SemgrepUnavailableError
from app.services.semgrep_service import execute_semgrep_task
from app.services.audit_service import record_event

router = APIRouter(tags=["scans"])


def _project(db, project_id):
    project = db.get(Project, project_id)
    if not project: raise HTTPException(404, "项目不存在")
    return project


@router.post("/projects/{project_id}/scans/semgrep", response_model=SemgrepScanResult)
def create_scan(project_id: int, db: Session = Depends(get_db)):
    project = _project(db, project_id)
    if not project.source_file_count: raise HTTPException(400, "项目没有可扫描的源文件")
    running = db.scalar(select(ScanTask.id).where(ScanTask.project_id == project_id, ScanTask.scan_type == "semgrep", ScanTask.status == "running"))
    if running: raise HTTPException(409, "该项目已有扫描任务正在运行")
    task = ScanTask(project_id=project_id, scan_type="semgrep", status="pending", rule_source="local:cpp-security.yml")
    db.add(task); db.commit(); db.refresh(task)
    record_event(db, "semgrep_scan", "run", "started", "Semgrep 静态扫描开始",
                 project_id=project_id, entity_type="scan_task", entity_id=task.id)
    try:
        warnings = execute_semgrep_task(db, project, task)
    except SemgrepUnavailableError as exc:
        record_event(db, "semgrep_scan", "run", "failed", "Semgrep 静态扫描失败",
                     project_id=project_id, entity_type="scan_task", entity_id=task.id)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except Exception as exc:
        record_event(db, "semgrep_scan", "run", "failed", "Semgrep 静态扫描失败",
                     project_id=project_id, entity_type="scan_task", entity_id=task.id)
        raise HTTPException(500, "Semgrep 扫描失败，请查看任务详情") from exc
    record_event(db, "semgrep_scan", "run", "succeeded", "Semgrep 静态扫描完成",
                 project_id=project_id, entity_type="scan_task", entity_id=task.id,
                 context={"finding_count": task.finding_count, "files_scanned": task.files_scanned,
                          "duration_ms": task.duration_ms, "warning_count": task.warning_count})
    data = ScanTaskRead.model_validate(task).model_dump()
    return SemgrepScanResult(**data, warnings=warnings)


@router.get("/projects/{project_id}/scans", response_model=ScanTaskListResponse)
def list_scans(project_id: int, skip: int = Query(0, ge=0), limit: int = Query(20, ge=1, le=200),
               status_filter: Literal["pending", "running", "succeeded", "failed"] | None = Query(None, alias="status"), db: Session = Depends(get_db)):
    _project(db, project_id); filters = [ScanTask.project_id == project_id]
    if status_filter: filters.append(ScanTask.status == status_filter)
    total = db.scalar(select(func.count(ScanTask.id)).where(*filters)) or 0
    items = list(db.scalars(select(ScanTask).where(*filters).order_by(ScanTask.created_at.desc(), ScanTask.id.desc()).offset(skip).limit(limit)))
    return ScanTaskListResponse(total=total, items=items, skip=skip, limit=limit)


@router.get("/scans/{scan_id}", response_model=ScanTaskRead)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    task = db.get(ScanTask, scan_id)
    if not task: raise HTTPException(404, "扫描任务不存在")
    return task


@router.get("/scans/{scan_id}/findings", response_model=StaticFindingListResponse)
def list_findings(scan_id: int, skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
    severity: str | None = None, rule_id: str | None = None, mapped_only: bool = False,
    function_id: int | None = Query(None, ge=1), keyword: str | None = Query(None, max_length=255), db: Session = Depends(get_db)):
    if not db.get(ScanTask, scan_id): raise HTTPException(404, "扫描任务不存在")
    filters = [StaticFinding.scan_task_id == scan_id]
    if severity: filters.append(StaticFinding.severity == severity.upper())
    if rule_id: filters.append(StaticFinding.rule_id == rule_id)
    if mapped_only: filters.append(StaticFinding.function_id.is_not(None))
    if function_id: filters.append(StaticFinding.function_id == function_id)
    if keyword:
        q = f"%{keyword.strip()}%"; filters.append(or_(StaticFinding.message.ilike(q), StaticFinding.rule_id.ilike(q), StaticFinding.file_path.ilike(q), Function.name.ilike(q)))
    query = select(StaticFinding, Function.name).outerjoin(Function, Function.id == StaticFinding.function_id).where(*filters)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.execute(query.order_by(StaticFinding.severity.desc(), StaticFinding.file_path, StaticFinding.start_line).offset(skip).limit(limit)).all()
    items = [StaticFindingListItem(id=f.id, rule_id=f.rule_id, message=f.message, severity=f.severity,
        category=f.category, confidence=f.confidence, cwe=f.cwe, file_path=f.file_path,
        start_line=f.start_line, start_column=f.start_column, end_line=f.end_line, end_column=f.end_column,
        function_id=f.function_id, function_name=name, finding_fingerprint=f.finding_fingerprint) for f, name in rows]
    return StaticFindingListResponse(total=total, items=items, skip=skip, limit=limit)


@router.get("/findings/{finding_id}", response_model=StaticFindingDetail)
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    row = db.execute(select(StaticFinding, Function.name).outerjoin(Function, Function.id == StaticFinding.function_id).where(StaticFinding.id == finding_id)).one_or_none()
    if not row: raise HTTPException(404, "静态发现不存在")
    f, name = row; task = db.get(ScanTask, f.scan_task_id)
    return StaticFindingDetail(id=f.id, scan_task_id=f.scan_task_id, project_id=f.project_id, source_file_id=f.source_file_id,
        rule_id=f.rule_id, message=f.message, severity=f.severity, category=f.category, confidence=f.confidence, cwe=f.cwe,
        file_path=f.file_path, start_line=f.start_line, start_column=f.start_column, end_line=f.end_line, end_column=f.end_column,
        function_id=f.function_id, function_name=name, finding_fingerprint=f.finding_fingerprint,
        code_snippet=f.code_snippet, metadata=f.metadata_json, scan_task=task)
