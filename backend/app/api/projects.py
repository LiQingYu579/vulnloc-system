from pathlib import Path
from uuid import uuid4

from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import Function, Project, SourceFile
from app.schemas import (
    FunctionExtractionResult,
    FunctionListItem,
    FunctionListResponse,
    ProjectCreate,
    ProjectDetail,
    ProjectRead,
    SourceFileRead,
    UploadResult,
)
from app.services.archive_service import ArchiveValidationError
from app.services.project_service import list_project_files, replace_project_sources
from app.services.function_extractor import ParserInitializationError, extract_project_functions
from app.services.audit_service import record_event

router = APIRouter(prefix="/projects", tags=["projects"])


def _get_project_or_404(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="项目不存在")
    return project


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db)) -> Project:
    project = Project(name=payload.name, description=payload.description)
    db.add(project)
    try:
        db.commit()
        db.refresh(project)
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="项目创建失败") from exc
    record_event(db, "project", "create", "succeeded", "创建项目", project_id=project.id,
                 entity_type="project", entity_id=project.id)
    return project


@router.get("", response_model=list[ProjectRead])
def list_projects(db: Session = Depends(get_db)) -> list[Project]:
    return list(db.scalars(select(Project).order_by(Project.created_at.desc(), Project.id.desc())))


@router.get("/{project_id}", response_model=ProjectDetail)
def get_project(project_id: int, db: Session = Depends(get_db)) -> Project:
    return _get_project_or_404(db, project_id)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: int, db: Session = Depends(get_db)) -> None:
    project = _get_project_or_404(db, project_id)
    project_name = project.name
    db.delete(project)
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail="项目删除失败") from exc
    record_event(db, "project", "delete", "succeeded", f"删除项目：{project_name}",
                 project_id=None, entity_type="project", entity_id=project_id)


@router.get("/{project_id}/files", response_model=list[SourceFileRead])
def get_project_files(project_id: int, db: Session = Depends(get_db)) -> list:
    _get_project_or_404(db, project_id)
    return list_project_files(db, project_id)


@router.post("/{project_id}/functions/extract", response_model=FunctionExtractionResult)
def extract_functions(project_id: int, db: Session = Depends(get_db)) -> FunctionExtractionResult:
    project = _get_project_or_404(db, project_id)
    source_files = list_project_files(db, project_id)
    if not source_files:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="项目没有可解析的源文件")
    try:
        result = extract_project_functions(db, project, source_files)
        record_event(db, "source_index", "extract_functions", "succeeded", "函数索引提取完成",
                     project_id=project_id, entity_type="project", entity_id=project_id,
                     context={"source_file_count": result.source_file_count, "function_count": result.function_count,
                              "duration_ms": result.duration_ms, "warning_count": result.warning_count})
        return result
    except ParserInitializationError as exc:
        db.rollback()
        record_event(db, "source_index", "extract_functions", "failed", "函数索引提取失败",
                     project_id=project_id, entity_type="project", entity_id=project_id)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    except Exception as exc:
        db.rollback()
        record_event(db, "source_index", "extract_functions", "failed", "函数索引提取失败",
                     project_id=project_id, entity_type="project", entity_id=project_id)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="函数提取失败") from exc


@router.get("/{project_id}/functions", response_model=FunctionListResponse)
def get_project_functions(
    project_id: int,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    keyword: str | None = Query(None, max_length=255),
    language: Literal["C", "C++"] | None = None,
    source_file_id: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
) -> FunctionListResponse:
    _get_project_or_404(db, project_id)
    filters = [Function.project_id == project_id]
    if keyword and keyword.strip():
        search = f"%{keyword.strip()}%"
        filters.append(or_(Function.name.ilike(search), Function.qualified_name.ilike(search)))
    if language:
        filters.append(Function.language == language)
    if source_file_id:
        filters.append(Function.source_file_id == source_file_id)

    total = db.scalar(select(func.count(Function.id)).where(*filters)) or 0
    rows = db.execute(
        select(Function, SourceFile.file_path)
        .join(SourceFile, SourceFile.id == Function.source_file_id)
        .where(*filters)
        .order_by(SourceFile.file_path.asc(), Function.start_byte.asc(), Function.id.asc())
        .offset(skip)
        .limit(limit)
    ).all()
    items = [
        FunctionListItem(
            id=function.id,
            name=function.name,
            qualified_name=function.qualified_name,
            signature=function.signature,
            language=function.language,
            file_path=file_path,
            start_line=function.start_line,
            end_line=function.end_line,
            line_count=function.line_count,
            code_sha256=function.code_sha256,
            parse_status=function.parse_status,
        )
        for function, file_path in rows
    ]
    return FunctionListResponse(total=total, items=items, skip=skip, limit=limit)


@router.post("/{project_id}/upload", response_model=UploadResult)
def upload_project_archive(
    project_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> UploadResult:
    project = _get_project_or_404(db, project_id)
    archive_name = Path(file.filename or "").name
    if not archive_name.lower().endswith(".zip"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="仅支持 .zip 压缩包")

    uploads_root = Path(settings.storage_root) / "uploads"
    uploads_root.mkdir(parents=True, exist_ok=True)
    temporary_path = uploads_root / f"{uuid4().hex}.zip"
    uploaded_size = 0
    try:
        with temporary_path.open("wb") as output:
            while chunk := file.file.read(1024 * 1024):
                uploaded_size += len(chunk)
                if uploaded_size > settings.max_upload_size_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"上传文件超过 {settings.max_upload_size_bytes} 字节限制",
                    )
                output.write(chunk)
        source_file_count, warnings = replace_project_sources(db, project, temporary_path, archive_name)
    except ArchiveValidationError as exc:
        db.rollback()
        record_event(db, "source_upload", "upload_zip", "failed", "ZIP 上传或校验失败",
                     project_id=project_id, entity_type="project", entity_id=project_id)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except HTTPException:
        db.rollback()
        record_event(db, "source_upload", "upload_zip", "failed", "ZIP 上传失败",
                     project_id=project_id, entity_type="project", entity_id=project_id)
        raise
    except Exception as exc:
        db.rollback()
        record_event(db, "source_upload", "upload_zip", "failed", "源码包处理失败",
                     project_id=project_id, entity_type="project", entity_id=project_id)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="源码包处理失败") from exc
    finally:
        file.file.close()
        temporary_path.unlink(missing_ok=True)

    record_event(db, "source_upload", "upload_zip", "succeeded", "ZIP 上传与源码文件提取完成",
                 project_id=project_id, entity_type="project", entity_id=project_id,
                 context={"source_file_count": source_file_count, "warning_count": len(warnings),
                          "archive_size_bytes": uploaded_size})
    return UploadResult(
        project_id=project_id,
        archive_name=archive_name,
        source_file_count=source_file_count,
        warnings=warnings,
    )
