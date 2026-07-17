from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.demo_service import seed_demo

router = APIRouter(prefix="/demo", tags=["demo"])


@router.post("/seed")
def create_demo(run_semgrep: bool = Query(True), run_ranking: bool = Query(True), db: Session = Depends(get_db)):
    try: return seed_demo(db, run_semgrep=run_semgrep, run_ranking=run_ranking)
    except Exception as exc: raise HTTPException(500, "演示项目创建失败，可安全重试") from exc
