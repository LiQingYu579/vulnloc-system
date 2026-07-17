import shutil
from pathlib import Path
from uuid import uuid4

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Function, Project, SourceFile, StaticFinding
from app.services.archive_service import safe_extract_zip
from app.services.source_file_service import discover_source_files


def replace_project_sources(db: Session, project: Project, archive_path: Path, archive_name: str) -> tuple[int, list[str]]:
    storage_root = Path(settings.storage_root)
    project_root = storage_root / "projects" / str(project.id)
    source_root = project_root / "source"
    staging_root = project_root / f"source-staging-{uuid4().hex}"
    backup_root = project_root / f"source-backup-{uuid4().hex}"

    old_source_moved = False
    new_source_installed = False
    try:
        safe_extract_zip(
            archive_path,
            staging_root,
            max_members=settings.max_zip_members,
            max_total_size=settings.max_extracted_size_bytes,
        )
        discovered, warnings = discover_source_files(staging_root, settings.max_source_content_bytes)

        db.execute(update(StaticFinding).where(StaticFinding.project_id == project.id).values(function_id=None, source_file_id=None))
        db.execute(delete(Function).where(Function.project_id == project.id))
        db.execute(delete(SourceFile).where(SourceFile.project_id == project.id))
        db.add_all(
            [
                SourceFile(
                    project_id=project.id,
                    file_path=item.file_path,
                    language=item.language,
                    size_bytes=item.size_bytes,
                    line_count=item.line_count,
                    sha256=item.sha256,
                    content=item.content,
                )
                for item in discovered
            ]
        )
        project.original_archive_name = archive_name
        project.storage_path = str(source_root)
        project.source_file_count = len(discovered)
        project.function_count = 0

        project_root.mkdir(parents=True, exist_ok=True)
        if source_root.exists():
            source_root.rename(backup_root)
            old_source_moved = True
        staging_root.rename(source_root)
        new_source_installed = True
        db.commit()
    except Exception:
        db.rollback()
        if new_source_installed and source_root.exists():
            shutil.rmtree(source_root)
        if old_source_moved and backup_root.exists():
            backup_root.rename(source_root)
        if staging_root.exists():
            shutil.rmtree(staging_root)
        raise
    else:
        if backup_root.exists():
            shutil.rmtree(backup_root)
    return len(discovered), warnings


def list_project_files(db: Session, project_id: int) -> list[SourceFile]:
    return list(
        db.scalars(
            select(SourceFile)
            .where(SourceFile.project_id == project_id)
            .order_by(SourceFile.file_path.asc())
        )
    )
