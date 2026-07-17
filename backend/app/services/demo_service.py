import tempfile
import zipfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Project, RankingTask, ScanTask
from app.rankers.simple_risk import DEFAULT_WEIGHTS
from app.services.audit_service import record_event
from app.services.function_extractor import extract_project_functions
from app.services.project_service import list_project_files, replace_project_sources
from app.services.ranking_service import execute_ranking_task
from app.services.semgrep_service import execute_semgrep_task

DEMO_NAME = "VulnLoc Demo Project"


def seed_demo(db: Session, *, run_semgrep: bool, run_ranking: bool) -> dict:
    existing = db.scalar(select(Project).where(Project.name == DEMO_NAME).order_by(Project.id))
    if existing:
        scan = db.scalar(select(ScanTask).where(ScanTask.project_id == existing.id, ScanTask.status == "succeeded")
                         .order_by(ScanTask.created_at.desc(), ScanTask.id.desc()))
        ranking = db.scalar(select(RankingTask).where(RankingTask.project_id == existing.id, RankingTask.status == "succeeded")
                            .order_by(RankingTask.created_at.desc(), RankingTask.id.desc()))
        if run_semgrep and scan is None:
            scan = ScanTask(project_id=existing.id, scan_type="semgrep", status="pending", rule_source="local:cpp-security.yml")
            db.add(scan); db.commit(); db.refresh(scan)
            try: execute_semgrep_task(db, existing, scan)
            except Exception: scan = None
        if run_ranking and ranking is None and existing.function_count:
            ranking = RankingTask(project_id=existing.id, scan_task_id=scan.id if scan else None,
                ranker_type="simple-risk", ranker_version="1.0", status="pending", top_k=20,
                weights_json=DEFAULT_WEIGHTS, warnings_json=[])
            db.add(ranking); db.commit(); db.refresh(ranking)
            execute_ranking_task(db, existing, ranking, scan)
        record_event(db, "demo", "seed", "succeeded", "演示项目已存在，返回已有项目",
                     project_id=existing.id, entity_type="project", entity_id=existing.id,
                     context={"created": False})
        return _response(existing, False, db)
    project = Project(name=DEMO_NAME, description="受控 C/C++ 演示：函数提取、Semgrep 证据与可解释风险排序")
    db.add(project); db.commit(); db.refresh(project)
    asset_root = Path(__file__).resolve().parents[2] / "demo_assets" / "demo-vulnerable-project"
    if not asset_root.is_dir():
        raise RuntimeError("受控演示资源不存在")
    warnings: list[str] = []
    try:
        with tempfile.TemporaryDirectory(prefix="vulnloc-demo-") as temporary:
            archive = Path(temporary) / "vulnloc-demo.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
                for path in sorted(asset_root.rglob("*")):
                    if path.is_file(): output.write(path, path.relative_to(asset_root).as_posix())
            replace_project_sources(db, project, archive, archive.name)
        extract_project_functions(db, project, list_project_files(db, project.id))
        scan = None
        if run_semgrep:
            scan = ScanTask(project_id=project.id, scan_type="semgrep", status="pending", rule_source="local:cpp-security.yml")
            db.add(scan); db.commit(); db.refresh(scan)
            try: execute_semgrep_task(db, project, scan)
            except Exception as exc: warnings.append(f"Semgrep 未完成：{str(exc)[:200]}")
        if run_ranking:
            usable_scan = scan if scan and scan.status == "succeeded" else None
            ranking = RankingTask(project_id=project.id, scan_task_id=usable_scan.id if usable_scan else None,
                ranker_type="simple-risk", ranker_version="1.0", status="pending", top_k=20,
                weights_json=DEFAULT_WEIGHTS, warnings_json=[])
            db.add(ranking); db.commit(); db.refresh(ranking)
            execute_ranking_task(db, project, ranking, usable_scan)
        record_event(db, "demo", "seed", "succeeded", "一键演示项目准备完成",
                     project_id=project.id, entity_type="project", entity_id=project.id,
                     context={"created": True, "run_semgrep": run_semgrep, "run_ranking": run_ranking,
                              "warning_count": len(warnings)})
        response = _response(project, True, db); response["warnings"] = warnings; return response
    except Exception:
        record_event(db, "demo", "seed", "failed", "一键演示项目准备失败",
                     project_id=project.id, entity_type="project", entity_id=project.id)
        raise


def _response(project: Project, created: bool, db: Session) -> dict:
    scan_ok = bool(db.scalar(select(ScanTask.id).where(ScanTask.project_id == project.id, ScanTask.status == "succeeded")))
    ranking_ok = bool(db.scalar(select(RankingTask.id).where(RankingTask.project_id == project.id, RankingTask.status == "succeeded")))
    return {"project_id": project.id, "project_name": project.name, "created": created,
            "scan_completed": scan_ok, "ranking_completed": ranking_ok,
            "report_url": f"/projects/{project.id}/report", "warnings": []}
