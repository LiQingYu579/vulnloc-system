from app.models import Function, Project, RankingTask, RankResult, ScanTask, SourceFile, StaticFinding
from app.rankers.base import RankingCandidate, RankingFinding, RankerUnavailableError
from app.rankers.registry import get_ranker, list_rankers
from app.rankers.simple_risk import SimpleRiskRanker


def candidate(function_id=1, code="void f(){ strcpy(a,b); if(x && y) free(a); }", line_count=10):
    return RankingCandidate(function_id,1,1,"f","f","C","main.c",1,line_count,line_count,code,"void f()","a"*64)


def finding(finding_id=1,severity="WARNING",confidence="HIGH",fingerprint="fp"):
    return RankingFinding(finding_id,"vulnloc.c.security.dangerous-strcpy",severity,confidence,"security","review","CWE-120",fingerprint)


def test_simple_risk_is_deterministic_bounded_and_extracts_features():
    ranker=SimpleRiskRanker(); candidates=[candidate(2),candidate(1,"void clean(){}",500)]
    grouped={2:[finding(),finding(2,fingerprint="fp")]}
    first=ranker.rank(candidates,grouped); second=ranker.rank(candidates,grouped)
    assert first==second and [item.function_id for item in first.results]==[2,1]
    risky=first.results[0]
    assert 0<=risky.risk_score<=1 and risky.finding_count==1 and risky.dangerous_api_count==2
    assert risky.evidence["dangerous_apis"][0]["name"]=="strcpy"
    assert first.results[1].size_score==1


def test_feature_weights_order_and_token_lexer_boundaries():
    ranker=SimpleRiskRanker(); base=candidate()
    error=ranker.rank([base],{1:[finding(severity="ERROR")]}).results[0]
    warning=ranker.rank([base],{1:[finding(severity="WARNING")]}).results[0]
    info=ranker.rank([base],{1:[finding(severity="INFO")]}).results[0]
    assert error.static_evidence_score>warning.static_evidence_score>info.static_evidence_score
    high=ranker.rank([base],{1:[finding(confidence="HIGH")]}).results[0]
    medium=ranker.rank([base],{1:[finding(confidence="MEDIUM")]}).results[0]
    low=ranker.rank([base],{1:[finding(confidence="LOW")]}).results[0]
    assert high.static_evidence_score>medium.static_evidence_score>low.static_evidence_score
    code='void f(){ my_strcpy_wrapper(); /* strcpy(a,b); */ const char*s="strcpy(a,b)"; }'
    clean=ranker.rank([candidate(code=code)],{}).results[0]
    assert clean.dangerous_api_count==0 and clean.complexity_score==0


def seed_project(db):
    project=Project(name="ranking",source_file_count=1,function_count=2); db.add(project); db.flush()
    source=SourceFile(project_id=project.id,file_path="main.c",language="C",size_bytes=100,line_count=20,sha256="0"*64,content="x")
    db.add(source); db.flush()
    risky=Function(project_id=project.id,source_file_id=source.id,name="vulnerable_copy",qualified_name="vulnerable_copy",signature="void vulnerable_copy()",language="C",start_line=1,end_line=5,start_column=1,end_column=1,start_byte=0,end_byte=50,line_count=5,code="void vulnerable_copy(){strcpy(a,b);}",code_sha256="1"*64)
    clean=Function(project_id=project.id,source_file_id=source.id,name="clean",qualified_name="clean",signature="void clean()",language="C",start_line=7,end_line=8,start_column=1,end_column=1,start_byte=60,end_byte=80,line_count=2,code="void clean(){}",code_sha256="2"*64)
    db.add_all([risky,clean]); db.commit(); return project,risky,clean


def add_scan(db,project,risky,status="succeeded"):
    scan=ScanTask(project_id=project.id,status=status,scan_type="semgrep",rule_source="local"); db.add(scan); db.flush()
    if status=="succeeded":
        db.add(StaticFinding(scan_task_id=scan.id,project_id=project.id,source_file_id=risky.source_file_id,function_id=risky.id,
            rule_id="vulnloc.c.security.dangerous-strcpy",severity="WARNING",message="review",category="security",confidence="HIGH",cwe="CWE-120",file_path="main.c",start_line=1,start_column=1,end_line=1,end_column=5,finding_fingerprint=f"fp-{scan.id}",metadata_json={}))
    db.commit(); return scan


def test_ranking_api_without_scan_scores_every_function_and_returns_warning(client,db):
    project,risky,clean=seed_project(db)
    response=client.post(f"/api/projects/{project.id}/rankings/simple",json={"top_k":1,"use_static_scan":False})
    assert response.status_code==200,response.text
    data=response.json(); assert data["task"]["candidate_count"]==2 and data["task"]["result_count"]==2
    assert data["task"]["warning_count"]==1 and "仅使用代码特征" in data["task"]["warnings"][0]
    assert len(data["top_results"])==1
    results=db.query(RankResult).filter_by(ranking_task_id=data["task"]["id"]).order_by(RankResult.rank).all()
    assert len(results)==2 and [item.rank for item in results]==[1,2] and len({item.function_id for item in results})==2


def test_ranking_uses_latest_success_scan_history_filters_and_detail(client,db):
    project,risky,_=seed_project(db); old=add_scan(db,project,risky); latest=add_scan(db,project,risky)
    data=client.post(f"/api/projects/{project.id}/rankings/simple",json={"top_k":20}).json()
    assert data["task"]["scan_task_id"]==latest.id and data["task"]["warning_count"]==0
    top=data["top_results"][0]; assert top["function_name"]=="vulnerable_copy" and top["finding_count"]==1
    history=client.get(f"/api/projects/{project.id}/rankings?limit=1&status=succeeded").json()
    assert history["total"]==1 and history["items"][0]["id"]==data["task"]["id"]
    filtered=client.get(f"/api/rankings/{data['task']['id']}/results?has_findings=true&min_score=0.01").json()
    assert filtered["total"]==1
    detail=client.get(f"/api/rank-results/{top['id']}").json()
    assert detail["code"] and detail["evidence"]["static_findings"][0]["rule_id"].startswith("vulnloc.")


def test_ranking_validation_conflict_and_registry(client,db):
    assert client.post("/api/projects/999/rankings/simple",json={}).status_code==404
    empty=Project(name="empty"); db.add(empty); db.commit()
    assert client.post(f"/api/projects/{empty.id}/rankings/simple",json={}).status_code==400
    project,risky,_=seed_project(db); foreign=Project(name="foreign"); db.add(foreign); db.flush()
    wrong=ScanTask(project_id=foreign.id,status="succeeded",scan_type="semgrep",rule_source="local"); db.add(wrong); db.commit()
    assert client.post(f"/api/projects/{project.id}/rankings/simple",json={"scan_task_id":wrong.id}).status_code==400
    failed=add_scan(db,project,risky,"failed")
    assert client.post(f"/api/projects/{project.id}/rankings/simple",json={"scan_task_id":failed.id}).status_code==400
    running=RankingTask(project_id=project.id,ranker_type="simple-risk",ranker_version="1",status="running",top_k=20); db.add(running); db.commit()
    assert client.post(f"/api/projects/{project.id}/rankings/simple",json={}).status_code==409
    infos=client.get("/api/rankers").json(); pa=next(item for item in infos if item["ranker_type"]=="pa-srank")
    assert pa["available"] is False and pa["unavailable_reason"]
    try: get_ranker("pa-srank"); assert False
    except RankerUnavailableError: pass


def test_failed_ranking_task_preserves_previous_success(client,db,monkeypatch):
    project,_,_=seed_project(db)
    good=client.post(f"/api/projects/{project.id}/rankings/simple",json={"use_static_scan":False}).json()["task"]
    monkeypatch.setattr("app.services.ranking_service.get_ranker",lambda *_:(_ for _ in ()).throw(RuntimeError("controlled failure")))
    response=client.post(f"/api/projects/{project.id}/rankings/simple",json={"use_static_scan":False})
    assert response.status_code==500
    db.expire_all()
    assert db.get(RankingTask,good["id"]).status=="succeeded"
    failed=db.query(RankingTask).filter(RankingTask.id!=good["id"]).order_by(RankingTask.id.desc()).first()
    assert failed.status=="failed" and "controlled failure" in failed.error_message
    assert db.query(RankResult).filter_by(ranking_task_id=good["id"]).count()==2
