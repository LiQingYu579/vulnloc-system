import hashlib

import httpx

from app.models import AuditEvent, Function, Project, RankingTask, RankResult, ReferencePatchPair, SourceFile
from app.services import pa_srank_service


FD = "int copy(char *d,const char *s){strcpy(d,s);return 0;}"
FP = "int copy(char *d,size_t n,const char *s){snprintf(d,n,\"%s\",s);return 0;}"


def seed(db):
    project = Project(name="stage11c", source_file_count=1, function_count=1)
    db.add(project); db.flush()
    source = SourceFile(project_id=project.id, file_path="src/a.c", language="C", size_bytes=10,
        line_count=1, sha256="a" * 64, content=FD)
    db.add(source); db.flush()
    function = Function(project_id=project.id, source_file_id=source.id, name="copy", qualified_name="copy",
        signature="int copy()", language="C", start_line=1, end_line=1, start_column=1, end_column=2,
        start_byte=0, end_byte=len(FD), line_count=1, code=FD,
        code_sha256=hashlib.sha256(FD.encode()).hexdigest(), parse_status="extracted")
    pair = ReferencePatchPair(name="pair", language="C", vulnerable_function_name="copy",
        patched_function_name="copy", vulnerable_code=FD, patched_code=FP,
        vulnerable_code_sha256=hashlib.sha256(FD.encode()).hexdigest(),
        patched_code_sha256=hashlib.sha256(FP.encode()).hexdigest(), pair_sha256="b" * 64, source_type="manual")
    db.add_all([function, pair]); db.commit()
    return project, function, pair


def runtime_response(candidate_id):
    return [{"candidate_id": str(candidate_id), "rank": 1, "score": -0.125,
        "fd_similarity": 0.8, "fp_similarity": 0.2, "directional_difference": 0.6,
        "removed_fragment_evidence": 1.0, "added_fragment_evidence": 0.0}]


def test_backend_calls_runtime_persists_evidence_and_audit(client, db, monkeypatch):
    project, function, pair = seed(db)
    def fake_post(url, **kwargs):
        assert url.endswith("/rank")
        assert set(kwargs["json"]["candidates"][0]) == {"candidate_id", "code", "function_name", "file_path"}
        request = httpx.Request("POST", url)
        return httpx.Response(200, json=runtime_response(function.id), request=request)
    monkeypatch.setattr(pa_srank_service.httpx, "post", fake_post)
    validation = client.post(f"/api/projects/{project.id}/rankings/pa-srank/validate", json={
        "reference_patch_pair_id": pair.id, "task_type": "vulnerability", "top_k": 20})
    assert validation.status_code == 200
    response = client.post(f"/api/projects/{project.id}/rankings/pa-srank", json={
        "reference_patch_pair_id": pair.id, "task_type": "vulnerability", "top_k": 20})
    assert response.status_code == 200
    payload = response.json()
    assert payload["task"]["reference_patch_pair"] == "pair"
    assert payload["top_results"][0]["fd_similarity"] == 0.8
    assert payload["top_results"][0]["directional_difference"] == 0.6
    result = db.query(RankResult).one()
    assert float(result.score) == -0.125
    assert float(result.removed_fragment_evidence) == 1.0
    assert db.query(RankingTask).filter_by(status="succeeded", task_type="vulnerability").count() == 1
    assert db.query(AuditEvent).filter_by(event_type="pa_srank", action="execute", status="succeeded").count() == 1
    workflow = client.get(f"/api/projects/{project.id}/workflow-status").json()
    steps = {step["key"]: step for step in workflow["steps"]}
    assert steps["reference_pair_selected"]["status"] == "completed"
    assert steps["pa_input_validated"]["status"] == "completed"
    assert steps["pa_ranking_completed"]["status"] == "completed"
    assert workflow["progress_percent"] == round(
        sum(step["status"] == "completed" for step in workflow["steps"]) / len(workflow["steps"]) * 100
    )


def test_patch_task_and_runtime_unavailable_returns_503(client, db, monkeypatch):
    project, function, pair = seed(db)
    monkeypatch.setattr(pa_srank_service, "call_runtime", lambda *args, **kwargs: runtime_response(function.id))
    response = client.post(f"/api/projects/{project.id}/rankings/pa-srank", json={
        "reference_patch_pair_id": pair.id, "task_type": "patch", "top_k": 1})
    assert response.status_code == 200
    db.query(AuditEvent).delete(); db.query(RankResult).delete(); db.query(RankingTask).delete(); db.commit()
    def unavailable(*args, **kwargs):
        raise pa_srank_service.PASRankRuntimeUnavailable("offline")
    monkeypatch.setattr(pa_srank_service, "call_runtime", unavailable)
    response = client.post(f"/api/projects/{project.id}/rankings/pa-srank", json={
        "reference_patch_pair_id": pair.id, "task_type": "patch", "top_k": 1})
    assert response.status_code == 503
    assert db.query(RankingTask).filter_by(status="failed").count() == 1
    assert db.query(AuditEvent).filter_by(event_type="pa_srank", status="failed").count() == 1
