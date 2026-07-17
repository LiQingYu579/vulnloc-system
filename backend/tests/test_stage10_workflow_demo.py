from app.models import AuditEvent, Project, RankingTask


def test_workflow_status_for_empty_project(client):
    project = client.post("/api/projects", json={"name": "workflow empty"}).json()
    response = client.get(f"/api/projects/{project['id']}/workflow-status")
    assert response.status_code == 200
    data = response.json()
    assert data["recommended_action"]["key"] == "upload_source"
    assert data["steps"][0]["status"] == "completed"
    assert data["steps"][1]["status"] == "ready"
    assert "安全评分" in data["note"]


def test_demo_seed_is_idempotent_audited_and_never_creates_pa_result(client, db):
    first = client.post("/api/demo/seed?run_semgrep=false&run_ranking=true")
    assert first.status_code == 200
    first_data = first.json()
    assert first_data["created"] is True
    assert first_data["ranking_completed"] is True
    second = client.post("/api/demo/seed?run_semgrep=false&run_ranking=true")
    assert second.status_code == 200
    assert second.json()["created"] is False
    assert second.json()["project_id"] == first_data["project_id"]
    assert db.query(Project).filter_by(name="VulnLoc Demo Project").count() == 1
    assert db.query(RankingTask).filter_by(ranker_type="pa-srank").count() == 0
    assert db.query(AuditEvent).filter_by(event_type="demo", action="seed").count() == 2

    workflow = client.get(f"/api/projects/{first_data['project_id']}/workflow-status").json()
    assert workflow["recommended_action"]["key"] == "run_scan"
    assert workflow["steps"][1]["status"] == "completed"
    assert workflow["steps"][2]["status"] == "completed"
    assert workflow["steps"][4]["status"] == "completed"


def test_pa_srank_runtime_status_is_honest_when_container_is_absent(client):
    status = client.get("/api/pipelines/pa-srank/status").json()
    assert status["lifecycle_state"] == "not_installed"
    assert status["execution_enabled"] is False
