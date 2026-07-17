import json

from app.models import AuditEvent, Function, Project, SourceFile, StaticFinding
from app.services.audit_service import record_event


def test_empty_dashboard_and_report(client):
    summary = client.get("/api/dashboard/summary")
    assert summary.status_code == 200
    assert summary.json()["project_count"] == 0
    assert summary.json()["pa_srank"]["lifecycle_state"] == "not_installed"
    project = client.post("/api/projects", json={"name": "empty report"}).json()
    report = client.get(f"/api/projects/{project['id']}/report")
    assert report.status_code == 200
    assert report.json()["top_findings"] == []
    assert report.json()["top_ranked_functions"] == []
    assert "probability" not in json.dumps(report.json()).lower()


def test_audit_creation_order_and_context_sanitizing(client, db):
    project = client.post("/api/projects", json={"name": "audit"}).json()
    assert db.query(AuditEvent).filter_by(project_id=project["id"], action="create").one()
    record_event(db, "test", "sanitize", "succeeded", "safe", project_id=project["id"],
                 context={"code": "secret source", "password": "secret", "count": 2})
    event = db.query(AuditEvent).filter_by(action="sanitize").one()
    assert event.context_json == {"count": 2}
    response = client.get("/api/dashboard/recent-activities?limit=10")
    ids = [item["id"] for item in response.json()]
    assert ids == sorted(ids, reverse=True)


def test_exports_bom_formula_protection_and_print_has_no_source(client, db):
    project = Project(name="exports", source_file_count=1, function_count=1)
    db.add(project); db.commit(); db.refresh(project)
    source = SourceFile(project_id=project.id, file_path="=danger.c", language="C", size_bytes=12,
                        line_count=1, sha256="0" * 64, content="TOP_SECRET_SOURCE")
    db.add(source); db.commit(); db.refresh(source)
    function = Function(project_id=project.id, source_file_id=source.id, name="unsafe", qualified_name="unsafe",
        signature="void unsafe()", language="C", start_line=1, end_line=1, start_column=1, end_column=1,
        start_byte=0, end_byte=12, line_count=1, code="TOP_SECRET_SOURCE", code_sha256="1" * 64,
        parse_status="extracted")
    db.add(function); db.commit(); db.refresh(function)
    from app.models import ScanTask
    scan = ScanTask(project_id=project.id, status="succeeded", rule_source="local", finding_count=1)
    db.add(scan); db.commit(); db.refresh(scan)
    db.add(StaticFinding(scan_task_id=scan.id, project_id=project.id, source_file_id=source.id,
        function_id=function.id, rule_id="=FORMULA", severity="ERROR", message="+message",
        file_path="=danger.c", start_line=1, start_column=1, end_line=1, end_column=2,
        finding_fingerprint="f" * 64))
    db.commit()
    csv_response = client.get(f"/api/projects/{project.id}/findings/export.csv")
    assert csv_response.content.startswith(b"\xef\xbb\xbf")
    assert "'=FORMULA" in csv_response.content.decode("utf-8-sig")
    html_response = client.get(f"/api/projects/{project.id}/report/print")
    assert "TOP_SECRET_SOURCE" not in html_response.text
    json_response = client.get(f"/api/projects/{project.id}/report/export.json")
    assert "attachment" in json_response.headers["content-disposition"]
    assert client.get("/api/projects/999999/report").status_code == 404
