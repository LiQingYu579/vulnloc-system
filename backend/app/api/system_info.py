from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.services.pipeline_loader import get_pa_srank_pipeline_status


router = APIRouter(tags=["system"])


@router.get("/system/info")
def system_info(db: Session = Depends(get_db)) -> dict:
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "系统数据库尚未就绪") from exc

    pipeline = get_pa_srank_pipeline_status()
    pa_ready = pipeline["lifecycle_state"] == "ready" and pipeline["execution_enabled"]
    return {
        "system_name": "VulnLoc",
        "system_version": "1.0.0",
        "description": "智能代码安全分析与漏洞函数定位系统",
        "release_date": "2026-07-17",
        "services": {
            "backend": {"status": "ready", "framework": "FastAPI"},
            "database": {"status": "ready", "type": settings.database_type.upper()},
            "frontend": {"status": "ready", "framework": "Vue 3 / Nginx"},
            "static_analysis": {
                "status": "ready" if settings.semgrep_enabled else "disabled", "name": "Semgrep"
            },
            "simple_ranker": {"status": "ready", "name": "SimpleRiskRanker", "version": "1.0"},
            "pa_srank": {
                "status": "ready" if pa_ready else "unavailable",
                "name": "PA-SRank MegaVul",
                "version": pipeline["pipeline_version"] if pa_ready else None,
                "runtime": "Python 3.8 isolated container",
                "supported_tasks": pipeline["supported_task_types"],
                "score_type": "ranking_score",
                "smoke_test_passed": bool(pipeline.get("smoke_test_passed")) if pa_ready else False,
                "semantic_rerank_enabled": False,
                "gpu_required": False,
            },
        },
        "score_notice": "所有分数均用于相对排序，不是漏洞概率；结果需要人工安全审计。",
    }
