from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import RankingTask, ReferencePatchPair
from app.schemas import (ReferencePatchPairCreate, ReferencePatchPairDetail, ReferencePatchPairImportRequest,
    ReferencePatchPairImportResponse, ReferencePatchPairImportResult, ReferencePatchPairListResponse,
    ReferencePatchPairRead, ReferencePatchPairUpdate)
from app.services.reference_pair_service import create_reference_pair
from app.services.audit_service import record_event

router = APIRouter(prefix="/reference-pairs", tags=["reference-pairs"])


@router.post("", response_model=ReferencePatchPairDetail, status_code=201)
def create_pair(body: ReferencePatchPairCreate, db: Session = Depends(get_db)):
    try:
        pair = create_reference_pair(db, body)
        record_event(db, "reference_pair", "create", "succeeded", "创建参考补丁函数对",
                     entity_type="reference_patch_pair", entity_id=pair.id,
                     context={"language": pair.language, "source_type": pair.source_type})
        return pair
    except ValueError as exc: raise HTTPException(409 if "已存在" in str(exc) else 400, str(exc)) from exc


@router.get("", response_model=ReferencePatchPairListResponse)
def list_pairs(skip: int = Query(0, ge=0), limit: int = Query(20, ge=1, le=200), keyword: str | None = None,
    language: str | None = None, source_type: str | None = None, cve_id: str | None = None,
    db: Session = Depends(get_db)):
    filters=[]
    if keyword:
        q=f"%{keyword.strip()}%"; filters.append(or_(ReferencePatchPair.name.ilike(q), ReferencePatchPair.cve_id.ilike(q),
            ReferencePatchPair.vulnerable_function_name.ilike(q), ReferencePatchPair.patched_function_name.ilike(q)))
    if language: filters.append(ReferencePatchPair.language==language)
    if source_type: filters.append(ReferencePatchPair.source_type==source_type)
    if cve_id: filters.append(ReferencePatchPair.cve_id==cve_id)
    total=db.scalar(select(func.count(ReferencePatchPair.id)).where(*filters)) or 0
    items=list(db.scalars(select(ReferencePatchPair).where(*filters).order_by(ReferencePatchPair.created_at.desc(),ReferencePatchPair.id.desc()).offset(skip).limit(limit)))
    return ReferencePatchPairListResponse(total=total,items=items,skip=skip,limit=limit)


@router.get("/{pair_id:int}", response_model=ReferencePatchPairDetail)
def get_pair(pair_id:int,db:Session=Depends(get_db)):
    pair=db.get(ReferencePatchPair,pair_id)
    if not pair: raise HTTPException(404,"补丁函数对不存在")
    return pair


@router.put("/{pair_id:int}", response_model=ReferencePatchPairDetail)
def update_pair(pair_id:int,body:ReferencePatchPairUpdate,db:Session=Depends(get_db)):
    pair=db.get(ReferencePatchPair,pair_id)
    if not pair: raise HTTPException(404,"补丁函数对不存在")
    for key,value in body.model_dump(exclude_unset=True).items(): setattr(pair,key,value)
    db.commit(); db.refresh(pair); return pair


@router.delete("/{pair_id:int}",status_code=204)
def delete_pair(pair_id:int,db:Session=Depends(get_db)):
    pair=db.get(ReferencePatchPair,pair_id)
    if not pair: raise HTTPException(404,"补丁函数对不存在")
    if db.scalar(select(func.count(RankingTask.id)).where(RankingTask.reference_pair_id==pair_id)):
        raise HTTPException(409,"补丁函数对已被排名任务引用，不能删除")
    db.delete(pair); db.commit()
    record_event(db, "reference_pair", "delete", "succeeded", "删除参考补丁函数对",
                 entity_type="reference_patch_pair", entity_id=pair_id)


@router.post("/import-json",response_model=ReferencePatchPairImportResponse)
def import_pairs(body:ReferencePatchPairImportRequest,db:Session=Depends(get_db)):
    if len(body.items)>settings.max_reference_import_records: raise HTTPException(400,"导入记录数超过限制")
    total_chars=sum(len(item.vulnerable_code)+len(item.patched_code) for item in body.items)
    if total_chars>settings.max_reference_import_chars: raise HTTPException(400,"导入代码总字符数超过限制")
    results=[]
    for index,item in enumerate(body.items):
        try:
            pair=create_reference_pair(db,ReferencePatchPairCreate(**item.model_dump()))
            results.append(ReferencePatchPairImportResult(index=index,success=True,pair_id=pair.id))
        except ValueError as exc:
            results.append(ReferencePatchPairImportResult(index=index,success=False,error=str(exc)))
    succeeded=sum(item.success for item in results)
    return ReferencePatchPairImportResponse(total=len(results),succeeded=succeeded,failed=len(results)-succeeded,items=results)
