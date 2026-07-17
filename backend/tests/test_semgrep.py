import shutil
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest

from app.config import settings
from app.models import Function, Project, ScanTask, SourceFile, StaticFinding
from app.services.finding_mapper import map_finding, normalize_finding_path
from app.services.semgrep_runner import (ParsedFinding, SemgrepExecutionResult, SemgrepOutputError,
    build_semgrep_command, check_semgrep_available, normalize_rule_id, parse_semgrep_json, run_semgrep_scan)


def zip_bytes(name="main.c", content=b"void vulnerable_copy(char*d,char*s){strcpy(d,s);}"):
    out=BytesIO()
    with ZipFile(out,"w") as z: z.writestr(name,content)
    return out.getvalue()


def make_project(client, extract=True):
    p=client.post("/api/projects",json={"name":"scan"}).json()
    assert client.post(f"/api/projects/{p['id']}/upload",files={"file":("s.zip",zip_bytes(),"application/zip")}).status_code==200
    if extract: assert client.post(f"/api/projects/{p['id']}/functions/extract").status_code==200
    return p


def payload(duplicate=False):
    item={"check_id":"vulnloc.c.security.dangerous-strcpy","path":"main.c","start":{"line":1,"col":24},"end":{"line":1,"col":35},
          "extra":{"message":"潜在风险，建议人工审计","severity":"WARNING","lines":"strcpy(d,s)","fingerprint":"stable-1",
                   "metadata":{"category":"security","confidence":"HIGH","cwe":["CWE-120"]}}}
    return {"version":"1.test","paths":{"scanned":["main.c"]},"results":[item,item] if duplicate else [item],"errors":[]}


def test_semgrep_unavailable(monkeypatch):
    monkeypatch.setattr(shutil,"which",lambda _:None)
    assert check_semgrep_available().available is False


def test_command_is_controlled_and_shell_false(monkeypatch,tmp_path):
    root=Path(settings.storage_root)/"projects"/"1"/"source"; root.mkdir(parents=True,exist_ok=True)
    rules=tmp_path/"rules"; rules.mkdir(); monkeypatch.setattr(settings,"semgrep_rules_path",str(rules))
    command=build_semgrep_command(root,tmp_path/"out.json")
    assert command[0]==settings.semgrep_command and "--allow-local-builds" not in command
    assert command[command.index("--project-root")+1] == str(root.resolve())
    assert command[command.index("--config")+1] == str(rules.resolve())
    assert command[-1] == "."
    calls=[]
    monkeypatch.setattr("app.services.semgrep_runner.check_semgrep_available",lambda:type("A",(),{"available":True,"version":"1","reason":None})())
    def fake_run(*args,**kwargs):
        calls.append(kwargs); (tmp_path/"out.json").write_text('{"results":[]}',encoding="utf-8")
        return type("R",(),{"returncode":0,"stderr":"","stdout":""})()
    monkeypatch.setattr("app.services.semgrep_runner.subprocess.run",fake_run)
    run_semgrep_scan(root,tmp_path/"out.json")
    assert calls[0]["shell"] is False
    assert calls[0]["cwd"] == str(root.resolve())
    assert calls[0]["env"]["PYTHONUTF8"] == "1"
    assert calls[0]["env"]["PYTHONIOENCODING"] == "utf-8"


def test_reject_external_scan_path(tmp_path):
    with pytest.raises(Exception,match="受控项目"):
        build_semgrep_command(tmp_path,tmp_path/"out.json")


def test_parse_json_optional_invalid_and_deduplicate():
    parsed=parse_semgrep_json(payload(True)); assert len(parsed.findings)==1
    counted=payload(); counted["paths"]["scanned"]=["main.c","./main.c","src/a.c"]
    assert parse_semgrep_json(counted).files_scanned==2
    minimal={"results":[{"check_id":"r","path":"a.c","start":{"line":1}}]}
    assert parse_semgrep_json(minimal).findings[0].severity=="INFO"
    mixed={"results":[{"bad":1},payload()["results"][0]]}
    assert len(parse_semgrep_json(mixed).findings)==1 and parse_semgrep_json(mixed).warnings
    with pytest.raises(SemgrepOutputError): parse_semgrep_json({"results":{}})


def test_rule_id_normalization_never_exposes_absolute_rule_path():
    absolute=r"E:\\CodexSpace\\vulnloc-system\\backend\\semgrep_rules\\cpp-security.vulnloc.c.security.dangerous-strcpy"
    assert normalize_rule_id(absolute,{})=="vulnloc.c.security.dangerous-strcpy"
    assert normalize_rule_id(absolute,{"canonical_rule_id":"vulnloc.c.security.canonical"})=="vulnloc.c.security.canonical"
    fallback=normalize_rule_id(r"C:\\private\\rules\\custom-check",{})
    assert fallback=="semgrep.custom-check" and "C:" not in fallback and "private" not in fallback


def test_mapping_source_function_smallest_and_unmapped(db):
    p=Project(name="p"); db.add(p); db.flush()
    sf=SourceFile(project_id=p.id,file_path="src/a.c",language="C",size_bytes=1,line_count=20,sha256="0"*64,content="x"); db.add(sf); db.flush()
    outer=Function(project_id=p.id,source_file_id=sf.id,name="o",qualified_name="o",signature="o",language="C",start_line=1,end_line=20,start_column=1,end_column=1,start_byte=0,end_byte=20,line_count=20,code="x",code_sha256="1"*64)
    inner=Function(project_id=p.id,source_file_id=sf.id,name="i",qualified_name="i",signature="i",language="C",start_line=5,end_line=10,start_column=1,end_column=1,start_byte=5,end_byte=10,line_count=6,code="x",code_sha256="2"*64)
    db.add_all([outer,inner]); db.flush()
    f=ParsedFinding("r","source\\src\\a.c","m","WARNING",6,1,6,2,None,"x",{})
    path,mapped_sf,mapped_fn=map_finding(f,Path(settings.storage_root)/"projects"/str(p.id)/"source",[sf],[outer,inner])
    assert path=="src/a.c" and mapped_sf.id==sf.id and mapped_fn.name=="i"
    f2=ParsedFinding("r","other.c","m","INFO",1,1,1,2,None,"y",{})
    assert map_finding(f2,Path(settings.storage_root)/"projects"/str(p.id)/"source",[sf],[outer])[2] is None


def test_scan_api_success_history_findings_detail(client,monkeypatch):
    p=make_project(client)
    monkeypatch.setattr("app.services.semgrep_service.run_semgrep_scan",lambda root,out,project_id: SemgrepExecutionResult(payload(),"1.test",12))
    response=client.post(f"/api/projects/{p['id']}/scans/semgrep")
    assert response.status_code==200,response.text
    scan=response.json(); assert scan["status"]=="succeeded" and scan["finding_count"]==1 and scan["mapped_function_count"]==1
    history=client.get(f"/api/projects/{p['id']}/scans?limit=1").json(); assert history["total"]==1
    findings=client.get(f"/api/scans/{scan['id']}/findings?mapped_only=true&severity=WARNING").json(); assert findings["total"]==1
    detail=client.get(f"/api/findings/{findings['items'][0]['id']}")
    assert detail.status_code==200 and detail.json()["code_snippet"]
    assert detail.json()["function_name"] == "vulnerable_copy"


def test_scan_errors_and_conflict(client,db,monkeypatch):
    assert client.post("/api/projects/999/scans/semgrep").status_code==404
    empty=client.post("/api/projects",json={"name":"empty"}).json(); assert client.post(f"/api/projects/{empty['id']}/scans/semgrep").status_code==400
    p=make_project(client,False)
    running=ScanTask(project_id=p["id"],status="running",scan_type="semgrep",rule_source="local"); db.add(running); db.commit()
    assert client.post(f"/api/projects/{p['id']}/scans/semgrep").status_code==409
    running.status="failed"; db.commit()
    from app.services.semgrep_runner import SemgrepUnavailableError
    monkeypatch.setattr("app.services.semgrep_service.run_semgrep_scan",lambda *_:(_ for _ in ()).throw(SemgrepUnavailableError("未安装")))
    response=client.post(f"/api/projects/{p['id']}/scans/semgrep"); assert response.status_code==503
    db.expire_all()
    failed=db.query(ScanTask).filter(ScanTask.project_id==p["id"]).order_by(ScanTask.id.desc()).first()
    assert failed.status=="failed" and "未安装" in failed.error_message


def test_failed_scan_preserves_previous_success(client,db,monkeypatch):
    p=make_project(client)
    monkeypatch.setattr("app.services.semgrep_service.run_semgrep_scan",lambda *_:SemgrepExecutionResult(payload(),"1",1))
    good=client.post(f"/api/projects/{p['id']}/scans/semgrep").json()
    monkeypatch.setattr("app.services.semgrep_service.run_semgrep_scan",lambda *_:(_ for _ in ()).throw(SemgrepOutputError("bad json")))
    assert client.post(f"/api/projects/{p['id']}/scans/semgrep").status_code==500
    assert db.get(ScanTask,good["id"]).status=="succeeded"
    assert db.query(StaticFinding).filter_by(scan_task_id=good["id"]).count()==1


def test_database_sources_but_source_directory_empty_fails_without_semgrep(client,db,monkeypatch):
    p=make_project(client,False)
    project=db.get(Project,p["id"])
    source_root=Path(project.storage_path)
    for file_path in source_root.rglob("*"):
        if file_path.is_file(): file_path.unlink()
    called=False
    def should_not_run(*_):
        nonlocal called; called=True
    monkeypatch.setattr("app.services.semgrep_service.run_semgrep_scan",should_not_run)
    response=client.post(f"/api/projects/{p['id']}/scans/semgrep")
    assert response.status_code==500 and called is False
    db.expire_all()
    failed=db.query(ScanTask).filter_by(project_id=p["id"]).order_by(ScanTask.id.desc()).first()
    assert failed.status=="failed"
    assert failed.error_message=="数据库中存在源码记录，但项目源码目录为空或已丢失"


def test_disk_source_but_semgrep_scanned_paths_empty_fails(client,db,monkeypatch):
    p=make_project(client,False)
    empty_payload={"version":"1.test","paths":{"scanned":[]},"results":[],"errors":[]}
    monkeypatch.setattr("app.services.semgrep_service.run_semgrep_scan",lambda *_:SemgrepExecutionResult(empty_payload,"1",1))
    response=client.post(f"/api/projects/{p['id']}/scans/semgrep")
    assert response.status_code==500
    db.expire_all()
    failed=db.query(ScanTask).filter_by(project_id=p["id"]).order_by(ScanTask.id.desc()).first()
    assert failed.status=="failed" and failed.warning_count==0
    assert failed.error_message=="Semgrep 未选择任何目标文件，请检查项目根目录、忽略规则和文件扩展名"


def test_outer_gitignore_storage_does_not_hide_source(monkeypatch,tmp_path):
    repository=tmp_path/"repo"; repository.mkdir(); (repository/".gitignore").write_text("storage/\n",encoding="utf-8")
    storage=repository/"storage"; root=storage/"projects"/"7"/"source"; root.mkdir(parents=True)
    (root/"main.c").write_text("void vulnerable_copy(char*d,char*s){strcpy(d,s);}",encoding="utf-8")
    rules=tmp_path/"rules"; rules.mkdir(); output=tmp_path/"result.json"
    monkeypatch.setattr(settings,"storage_root",str(storage)); monkeypatch.setattr(settings,"semgrep_rules_path",str(rules))
    monkeypatch.setattr("app.services.semgrep_runner.check_semgrep_available",lambda:type("A",(),{"available":True,"version":"1","reason":None})())
    calls=[]
    def fake_run(command,**kwargs):
        calls.append((command,kwargs))
        raw_payload=payload()
        absolute_source=str((root/"main.c").resolve())
        raw_payload["paths"]["scanned"]=[absolute_source]
        raw_payload["results"][0]["path"]=absolute_source
        output.write_text(json.dumps(raw_payload),encoding="utf-8")
        return type("R",(),{"returncode":0,"stderr":"","stdout":""})()
    import json
    monkeypatch.setattr("app.services.semgrep_runner.subprocess.run",fake_run)
    result=run_semgrep_scan(root,output,7)
    assert result.payload["paths"]["scanned"]==["main.c"]
    assert calls[0][0][-1]=="." and calls[0][1]["cwd"]==str(root.resolve())
    assert str(root.resolve()) not in output.read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("semgrep") is None,reason="Semgrep CLI 未安装")
def test_semgrep_rules_integration():
    import subprocess
    assert check_semgrep_available().available
    rules=Path(settings.semgrep_rules_path)
    assert subprocess.run([settings.semgrep_command,"scan","--validate","--config",str(rules)],shell=False).returncode==0
    assert subprocess.run([settings.semgrep_command,"--test","--config",str(rules),str(rules/"tests")],shell=False).returncode==0
