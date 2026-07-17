from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Function, Project, RankingTask, RankResult, ReferencePatchPair, SourceFile
from app.rankers.base import RankerUnavailableError
from app.rankers.registry import get_ranker, list_rankers
from app.rankers.simple_risk import DEFAULT_WEIGHTS
from app.rankers.pa_srank import PASRankAdapter
from app.schemas import (RankerInfo, RankingCreate, RankingExecutionResponse, RankingTaskListResponse,
    RankingTaskRead, RankResultDetail, RankResultListItem, RankResultListResponse, PASRankRequest,
    PASRankValidationResponse, PASRankPipelineStatus)
from app.services.ranking_service import execute_ranking_task, select_scan_task
from app.services.pipeline_loader import get_pa_srank_pipeline_status
from app.services.pa_srank_service import PASRankRuntimeUnavailable, execute_pa_srank_task
from app.services.pa_srank_protocol import OUTPUT_PROTOCOL_VERSION, PROTOCOL_VERSION
from app.services.audit_service import record_event

router = APIRouter(tags=["rankings"])


def _task_read(task: RankingTask) -> RankingTaskRead:
    return RankingTaskRead(
        id=task.id, project_id=task.project_id, scan_task_id=task.scan_task_id, reference_pair_id=task.reference_pair_id,
        reference_patch_pair=task.reference_pair.name if task.reference_pair else None,
        ranker_type=task.ranker_type, ranker_version=task.ranker_version, status=task.status,
        top_k=task.top_k, candidate_count=task.candidate_count, result_count=task.result_count,
        warning_count=task.warning_count, warnings=task.warnings_json or [], weights=task.weights_json or {},
        started_at=task.started_at, finished_at=task.finished_at, duration_ms=task.duration_ms,
        error_message=task.error_message, task_type=task.task_type, input_protocol_version=task.input_protocol_version,
        model_name=task.model_name, model_version=task.model_version, model_bundle_sha256=task.model_bundle_sha256,
        created_at=task.created_at, updated_at=task.updated_at,
    )


def _result_item(result: RankResult, function: Function, file_path: str) -> RankResultListItem:
    return RankResultListItem(
        id=result.id, ranking_task_id=result.ranking_task_id, function_id=result.function_id, rank=result.rank,
        score=float(result.score), static_evidence_score=float(result.static_evidence_score),
        dangerous_api_score=float(result.dangerous_api_score), complexity_score=float(result.complexity_score),
        size_score=float(result.size_score), finding_count=result.finding_count,
        dangerous_api_count=result.dangerous_api_count, function_name=function.name,
        qualified_name=function.qualified_name, language=function.language, file_path=file_path,
        start_line=function.start_line, end_line=function.end_line,
        similarity_fd=float(result.similarity_fd) if result.similarity_fd is not None else None,
        similarity_fp=float(result.similarity_fp) if result.similarity_fp is not None else None,
        directional_margin=float(result.directional_margin) if result.directional_margin is not None else None,
        fd_similarity=float(result.similarity_fd) if result.similarity_fd is not None else None,
        fp_similarity=float(result.similarity_fp) if result.similarity_fp is not None else None,
        directional_difference=float(result.directional_margin) if result.directional_margin is not None else None,
        model_score=float(result.model_score) if result.model_score is not None else None,
        removed_fragment_evidence=float(result.removed_fragment_evidence) if result.removed_fragment_evidence is not None else None,
        added_fragment_evidence=float(result.added_fragment_evidence) if result.added_fragment_evidence is not None else None,
        evidence=result.evidence_json or {},
    )


@router.get("/rankers", response_model=list[RankerInfo])
def get_rankers(): return list_rankers()


@router.get("/pipelines/pa-srank/status",response_model=PASRankPipelineStatus)
def pa_srank_pipeline_status(): return get_pa_srank_pipeline_status()


@router.get("/models/pa-srank/status",response_model=PASRankPipelineStatus)
def pa_srank_model_status_alias():
    return {**get_pa_srank_pipeline_status(), "deprecated": True, "replacement": "/api/pipelines/pa-srank/status"}


def _validate_pa_srank(db:Session,project_id:int,body:PASRankRequest):
    project=db.get(Project,project_id)
    if not project: raise HTTPException(404,"项目不存在")
    if not project.function_count: raise HTTPException(400,"项目尚未提取函数")
    pair=db.get(ReferencePatchPair,body.reference_pair_id)
    if not pair: raise HTTPException(404,"参考补丁函数对不存在")
    adapter=PASRankAdapter()
    try: build_result=adapter.build_input_with_stats(db,project,pair,body.task_type)
    except ValueError as exc: raise HTTPException(400,str(exc)) from exc
    return project,pair,adapter,build_result


@router.post("/projects/{project_id}/rankings/pa-srank/validate",response_model=PASRankValidationResponse)
def validate_pa_srank(project_id:int,body:PASRankRequest,include_debug:bool=False,db:Session=Depends(get_db)):
    _,pair,_,build_result=_validate_pa_srank(db,project_id,body); status=get_pa_srank_pipeline_status()
    record_event(db, "pa_srank", "validate_input", "validated", "PA-SRank 输入协议验证完成",
                 project_id=project_id, entity_type="reference_patch_pair", entity_id=pair.id,
                 context={"task_type": body.task_type, "compatible_candidate_count": build_result.compatible_candidate_count,
                          "lifecycle_state": status["lifecycle_state"], "execution_enabled": status["execution_enabled"]})
    return PASRankValidationResponse(total_function_count=build_result.total_function_count,
        compatible_candidate_count=build_result.compatible_candidate_count,
        skipped_incompatible_count=build_result.skipped_incompatible_count,
        skipped_empty_code_count=build_result.skipped_empty_code_count,
        reference_pair_summary=pair, task_type=body.task_type,
        input_protocol_version=PROTOCOL_VERSION, output_protocol_version=OUTPUT_PROTOCOL_VERSION,
        pipeline_status=status, validation_errors=[],
        validation_warnings=build_result.validation_warnings,
        debug_input=build_result.protocol.model_dump() if include_debug else None)


@router.post("/projects/{project_id}/rankings/pa-srank", response_model=RankingExecutionResponse)
def execute_pa_srank(project_id:int,body:PASRankRequest,db:Session=Depends(get_db)):
    project,pair,_,build_result=_validate_pa_srank(db,project_id,body)
    try:
        task=execute_pa_srank_task(db,project,pair,build_result,body.task_type,body.top_k)
    except PASRankRuntimeUnavailable as exc:
        record_event(db,"pa_srank","execute","failed","PA-SRank runtime unavailable",
            project_id=project_id,entity_type="reference_patch_pair",entity_id=pair.id,
            context={"task_type":body.task_type})
        raise HTTPException(503,"PA-SRank runtime is unavailable") from exc
    except Exception as exc:
        record_event(db,"pa_srank","execute","failed","PA-SRank ranking failed",
            project_id=project_id,entity_type="reference_patch_pair",entity_id=pair.id,
            context={"task_type":body.task_type})
        raise HTTPException(500,"PA-SRank ranking failed") from exc
    record_event(db,"pa_srank","execute","succeeded","PA-SRank ranking completed",
        project_id=project_id,entity_type="ranking_task",entity_id=task.id,
        context={"task_type":body.task_type,"candidate_count":task.candidate_count,"result_count":task.result_count})
    rows=db.execute(select(RankResult,Function,SourceFile.file_path).join(Function,Function.id==RankResult.function_id)
        .join(SourceFile,SourceFile.id==Function.source_file_id).where(RankResult.ranking_task_id==task.id)
        .order_by(RankResult.rank)).all()
    return RankingExecutionResponse(task=_task_read(task),top_results=[_result_item(*row) for row in rows])


@router.post("/projects/{project_id}/rankings/simple", response_model=RankingExecutionResponse)
def create_ranking(project_id: int, body: RankingCreate, db: Session = Depends(get_db)):
    project = db.get(Project, project_id)
    if not project: raise HTTPException(404, "项目不存在")
    if not project.function_count: raise HTTPException(400, "项目尚未提取函数")
    running = db.scalar(select(RankingTask.id).where(RankingTask.project_id == project_id,
        RankingTask.ranker_type == "simple-risk", RankingTask.status == "running"))
    if running: raise HTTPException(409, "该项目已有 SimpleRiskRanker 任务正在运行")
    try:
        ranker = get_ranker("simple-risk")
        scan = select_scan_task(db, project_id, body.scan_task_id, body.use_static_scan)
    except (ValueError, RankerUnavailableError) as exc:
        raise HTTPException(400, str(exc)) from exc
    task = RankingTask(project_id=project_id, scan_task_id=scan.id if scan else None,
        ranker_type=ranker.ranker_type, ranker_version=ranker.version, status="pending", top_k=body.top_k,
        weights_json=DEFAULT_WEIGHTS, warnings_json=[])
    db.add(task); db.commit(); db.refresh(task)
    try: execute_ranking_task(db, project, task, scan)
    except Exception as exc:
        record_event(db, "risk_ranking", "simple_risk", "failed", "SimpleRiskRanker 排序失败",
                     project_id=project_id, entity_type="ranking_task", entity_id=task.id)
        raise HTTPException(500, "函数风险排序失败，请查看任务详情") from exc
    record_event(db, "risk_ranking", "simple_risk", "succeeded", "SimpleRiskRanker 排序完成",
                 project_id=project_id, entity_type="ranking_task", entity_id=task.id,
                 context={"candidate_count": task.candidate_count, "result_count": task.result_count,
                          "duration_ms": task.duration_ms, "warning_count": task.warning_count})
    rows = db.execute(select(RankResult, Function, SourceFile.file_path).join(Function, Function.id == RankResult.function_id)
        .join(SourceFile, SourceFile.id == Function.source_file_id).where(RankResult.ranking_task_id == task.id)
        .order_by(RankResult.rank).limit(task.top_k)).all()
    return RankingExecutionResponse(task=_task_read(task), top_results=[_result_item(*row) for row in rows])


@router.get("/projects/{project_id}/rankings", response_model=RankingTaskListResponse)
def ranking_history(project_id: int, skip: int = Query(0, ge=0), limit: int = Query(20, ge=1, le=200),
    ranker_type: str | None = None, status: Literal["pending","running","succeeded","failed"] | None = None,
    db: Session = Depends(get_db)):
    if not db.get(Project, project_id): raise HTTPException(404, "项目不存在")
    filters = [RankingTask.project_id == project_id]
    if ranker_type: filters.append(RankingTask.ranker_type == ranker_type)
    if status: filters.append(RankingTask.status == status)
    total = db.scalar(select(func.count(RankingTask.id)).where(*filters)) or 0
    items = list(db.scalars(select(RankingTask).where(*filters).order_by(RankingTask.created_at.desc(), RankingTask.id.desc()).offset(skip).limit(limit)))
    return RankingTaskListResponse(total=total, items=[_task_read(item) for item in items], skip=skip, limit=limit)


@router.get("/rankings/{ranking_id}", response_model=RankingTaskRead)
def get_ranking(ranking_id: int, db: Session = Depends(get_db)):
    task=db.get(RankingTask,ranking_id)
    if not task: raise HTTPException(404,"排名任务不存在")
    return _task_read(task)


@router.get("/rankings/{ranking_id}/results", response_model=RankResultListResponse)
def ranking_results(ranking_id: int, skip: int = Query(0,ge=0), limit: int = Query(50,ge=1,le=200),
    keyword: str | None = Query(None,max_length=255), language: str | None = None,
    has_findings: bool | None = None, min_score: float | None = Query(None,ge=0,le=1),
    source_file_id: int | None = Query(None,ge=1), db: Session = Depends(get_db)):
    if not db.get(RankingTask,ranking_id): raise HTTPException(404,"排名任务不存在")
    filters=[RankResult.ranking_task_id==ranking_id]
    if keyword:
        q=f"%{keyword.strip()}%"; filters.append((Function.name.ilike(q)) | (Function.qualified_name.ilike(q)) | (SourceFile.file_path.ilike(q)))
    if language: filters.append(Function.language==language)
    if has_findings is True: filters.append(RankResult.finding_count>0)
    if has_findings is False: filters.append(RankResult.finding_count==0)
    if min_score is not None: filters.append(RankResult.score>=min_score)
    if source_file_id: filters.append(Function.source_file_id==source_file_id)
    base=select(RankResult,Function,SourceFile.file_path).join(Function,Function.id==RankResult.function_id).join(SourceFile,SourceFile.id==Function.source_file_id).where(*filters)
    total=db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows=db.execute(base.order_by(RankResult.rank).offset(skip).limit(limit)).all()
    return RankResultListResponse(total=total,items=[_result_item(*row) for row in rows],skip=skip,limit=limit)


@router.get("/rank-results/{result_id}",response_model=RankResultDetail)
def rank_result_detail(result_id:int,db:Session=Depends(get_db)):
    row=db.execute(select(RankResult,Function,SourceFile.file_path).join(Function,Function.id==RankResult.function_id).join(SourceFile,SourceFile.id==Function.source_file_id).where(RankResult.id==result_id)).one_or_none()
    if not row: raise HTTPException(404,"排名结果不存在")
    result,function,file_path=row; item=_result_item(result,function,file_path); task=db.get(RankingTask,result.ranking_task_id)
    return RankResultDetail(**item.model_dump(),project_id=result.project_id,source_file_id=function.source_file_id,
        signature=function.signature,code=function.code,ranking_task=_task_read(task))
