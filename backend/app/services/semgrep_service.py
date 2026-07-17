import logging
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Function, Project, ScanTask, SourceFile, StaticFinding
from app.services.finding_mapper import map_finding
from app.config import settings
from app.services.semgrep_runner import SemgrepError, SemgrepUnavailableError, parse_semgrep_json, run_semgrep_scan
from app.services.source_file_service import list_supported_source_files

logger = logging.getLogger(__name__)


def execute_semgrep_task(db: Session, project: Project, task: ScanTask) -> list[str]:
    warnings: list[str] = []
    task.status = "running"; task.started_at = datetime.now(); db.commit()
    source_root = Path(project.storage_path or "")
    output_file = source_root.parent / "scans" / f"semgrep-{task.id}.json"
    try:
        source_files_on_disk = list_supported_source_files(source_root)
        logger.info("Semgrep scan root=%s source_files=%d", source_root.resolve(), len(source_files_on_disk))
        if settings.semgrep_debug_targets:
            logger.debug("Semgrep target diagnostics files=%s", [path.relative_to(source_root).as_posix() for path in source_files_on_disk])
        if project.source_file_count > 0 and not source_files_on_disk:
            raise SemgrepError("数据库中存在源码记录，但项目源码目录为空或已丢失")
        execution = run_semgrep_scan(source_root, output_file, project.id)
        parsed = parse_semgrep_json(execution.payload)
        if source_files_on_disk and parsed.files_scanned == 0:
            raise SemgrepError("Semgrep 未选择任何目标文件，请检查项目根目录、忽略规则和文件扩展名")
        source_files = list(db.scalars(select(SourceFile).where(SourceFile.project_id == project.id)))
        functions = list(db.scalars(select(Function).where(Function.project_id == project.id)))
        if not functions:
            warnings.append("尚未提取函数，静态结果无法关联到函数")
        warnings.extend(parsed.warnings)
        mapped_count = 0
        persisted_count = 0
        for finding in parsed.findings:
            try:
                file_path, source_file, function = map_finding(finding, source_root, source_files, functions)
            except ValueError as exc:
                warnings.append(f"{finding.rule_id} 路径无效，已跳过：{exc}")
                continue
            if function: mapped_count += 1
            metadata = finding.metadata
            cwe = metadata.get("cwe")
            if isinstance(cwe, list): cwe = ", ".join(map(str, cwe))
            db.add(StaticFinding(scan_task_id=task.id, project_id=project.id,
                source_file_id=source_file.id if source_file else None, function_id=function.id if function else None,
                rule_id=finding.rule_id, message=finding.message, severity=finding.severity,
                category=str(metadata.get("category")) if metadata.get("category") else None,
                confidence=str(metadata.get("confidence")) if metadata.get("confidence") else None,
                cwe=str(cwe)[:255] if cwe else None, file_path=file_path,
                start_line=finding.start_line, start_column=finding.start_column,
                end_line=finding.end_line, end_column=finding.end_column,
                code_snippet=finding.code_snippet, finding_fingerprint=finding.fingerprint,
                metadata_json=metadata))
            persisted_count += 1
        task.status = "succeeded"; task.finished_at = datetime.now(); task.duration_ms = execution.duration_ms
        task.semgrep_version = execution.version or parsed.version; task.files_scanned = parsed.files_scanned
        task.finding_count = persisted_count; task.mapped_function_count = mapped_count
        task.warning_count = len(warnings); task.raw_result_path = str(output_file)
        logger.info("Semgrep scan completed root=%s source_files=%d scanned_files=%d findings=%d",
                    source_root.resolve(), len(source_files_on_disk), parsed.files_scanned, persisted_count)
        db.commit(); db.refresh(task)
        return warnings
    except Exception as exc:
        db.rollback()
        task = db.get(ScanTask, task.id)
        task.status = "failed"; task.finished_at = datetime.now()
        if task.started_at: task.duration_ms = round((task.finished_at - task.started_at).total_seconds() * 1000)
        task.error_message = str(exc)[:1000]; db.commit()
        raise
