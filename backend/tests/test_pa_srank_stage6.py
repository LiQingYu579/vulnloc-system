import hashlib
import json
from pathlib import Path

import pytest

from app.config import settings
from app.models import Function, Project, RankingTask, RankResult, ReferencePatchPair, SourceFile
from app.rankers.pa_srank import PASRankAdapter, PipelineUnavailableError
from app.services.model_bundle_validator import validate_pa_srank_bundle
from app.services.pa_srank_protocol import (OUTPUT_PROTOCOL_VERSION, PROTOCOL_VERSION, PASRankOutput,
    build_pa_srank_input, build_pa_srank_input_with_stats, serialize_pa_srank_input)
from app.services.reference_pair_service import reference_hashes


PAIR={"name":"CVE sample strcpy fix","cve_id":"CVE-2026-0001","language":"C",
    "vulnerable_function_name":"copy_input","patched_function_name":"copy_input",
    "vulnerable_code":"void copy_input(char*d,char*s){\r\n strcpy(d,s);\r\n}\r\n\r\n",
    "patched_code":"void copy_input(char*d,char*s){\n snprintf(d,16,\"%s\",s);\n}\n",
    "source_type":"manual","source_reference":None,"description":"test"}


def create_pair(client,data=None):
    response=client.post("/api/reference-pairs",json=data or PAIR)
    assert response.status_code==201,response.text
    return response.json()


def seed_project(db,language="C"):
    project=Project(name="pa",source_file_count=1,function_count=1); db.add(project); db.flush()
    source=SourceFile(project_id=project.id,file_path="src/main.c",language=language,size_bytes=1,line_count=1,sha256="0"*64,content="x")
    db.add(source); db.flush(); code="void candidate(){strcpy(a,b);}"
    function=Function(project_id=project.id,source_file_id=source.id,name="candidate",qualified_name="candidate",signature="void candidate()",language=language,start_line=1,end_line=1,start_column=1,end_column=1,start_byte=0,end_byte=len(code),line_count=1,code=code,code_sha256=hashlib.sha256(code.encode()).hexdigest())
    db.add(function); db.commit(); return project,function


def test_reference_pair_crud_hashes_and_code_visibility(client,db):
    pair=create_pair(client)
    vulnerable,patched,vh,ph,pair_hash=reference_hashes("C",PAIR["vulnerable_code"],PAIR["patched_code"])
    assert pair["pair_sha256"]==pair_hash and pair["vulnerable_code"]==vulnerable
    listing=client.get("/api/reference-pairs").json(); assert listing["total"]==1
    assert "vulnerable_code" not in listing["items"][0] and "patched_code" not in listing["items"][0]
    detail=client.get(f"/api/reference-pairs/{pair['id']}").json(); assert detail["patched_code"]==patched
    updated=client.put(f"/api/reference-pairs/{pair['id']}",json={"description":"updated"}).json()
    assert updated["description"]=="updated" and updated["pair_sha256"]==pair_hash
    assert client.post("/api/reference-pairs",json=PAIR).status_code==409


@pytest.mark.parametrize("field,value",[("vulnerable_code",""),("patched_code","")])
def test_reference_pair_rejects_empty_code(client,field,value):
    data={**PAIR,field:value}; assert client.post("/api/reference-pairs",json=data).status_code==422


def test_reference_pair_rejects_identical_and_protects_referenced_delete(client,db):
    data={**PAIR,"patched_code":PAIR["vulnerable_code"]}
    assert client.post("/api/reference-pairs",json=data).status_code==400
    pair=create_pair(client); project,_=seed_project(db)
    db.add(RankingTask(project_id=project.id,reference_pair_id=pair["id"],ranker_type="pa-srank",ranker_version="x",status="failed",top_k=20)); db.commit()
    assert client.delete(f"/api/reference-pairs/{pair['id']}").status_code==409


def test_reference_pair_import_has_per_item_results(client):
    good={**PAIR,"source_type":"imported-json"}; duplicate={**good}
    response=client.post("/api/reference-pairs/import-json",json={"items":[good,duplicate]})
    assert response.status_code==200,response.text
    data=response.json(); assert data["succeeded"]==1 and data["failed"]==1 and data["items"][1]["error"]


def test_protocol_filters_mixed_language_candidates_and_uses_database_code(client,db):
    pair_data=create_pair(client); pair=db.get(ReferencePatchPair,pair_data["id"]); project,c_function=seed_project(db)
    header=SourceFile(project_id=project.id,file_path="include/mixed.h",language="Header",size_bytes=1,
        line_count=2,sha256="1"*64,content="x")
    db.add(header); db.flush()
    cpp_code="void cpp_candidate(){std::copy(a,b,c);}"
    cpp_function=Function(project_id=project.id,source_file_id=header.id,name="cpp_candidate",
        qualified_name="cpp_candidate",signature="void cpp_candidate()",language="C++",start_line=2,end_line=2,
        start_column=1,end_column=1,start_byte=0,end_byte=len(cpp_code),line_count=1,code=cpp_code,
        code_sha256=hashlib.sha256(cpp_code.encode()).hexdigest())
    db.add(cpp_function); project.source_file_count=2; project.function_count=2; db.commit()

    result=build_pa_srank_input_with_stats(db,project,pair,"vulnerability_localization")
    protocol=result.protocol
    assert protocol.protocol_version==PROTOCOL_VERSION
    assert [candidate.function_id for candidate in protocol.candidates]==[c_function.id]
    assert protocol.candidates[0].code==c_function.code
    assert protocol.candidates[0].code_sha256==c_function.code_sha256
    assert result.total_function_count==2 and result.compatible_candidate_count==1
    assert result.skipped_incompatible_count==1 and result.skipped_empty_code_count==0
    assert "E:\\" not in serialize_pa_srank_input(protocol)


def test_protocol_rejects_project_without_compatible_language(client,db):
    pair_data=create_pair(client); pair=db.get(ReferencePatchPair,pair_data["id"]); project,_=seed_project(db,"C++")
    with pytest.raises(ValueError,match="^目标项目中没有与参考补丁对语言兼容的候选函数$"):
        build_pa_srank_input(db,project,pair,"patch_localization")
    response=client.post(f"/api/projects/{project.id}/rankings/pa-srank/validate",
        json={"reference_pair_id":pair.id,"task_type":"patch_localization"})
    assert response.status_code==400
    assert response.json()["detail"]=="目标项目中没有与参考补丁对语言兼容的候选函数"


def manifest(components=None,hashes=None,protocol=PROTOCOL_VERSION):
    return {"bundle_format_version":"1.0","pipeline_type":"pa-srank","pipeline_name":"PA-SRank","pipeline_version":"1",
        "input_protocol_version":protocol,"output_protocol_version":OUTPUT_PROTOCOL_VERSION,"source_commit":None,
        "active_profile":"general","supported_task_types":["vulnerability_localization","patch_localization"],
        "components":components or {"preprocessing":None,"feature_extractor":None,"diff_extractor":None,
            "ranking_engine":None,"token_unigram_vectorizer":None,"token_bigram_vectorizer":None,
            "char_ngram_vectorizer":None,"diff_fragment_vectorizer":None},
        "profiles":{"general":None,"megavul_d500":None,"cvefixes_d500":None},
        "semantic_reranker":{"enabled":False,"provider":None,"path":None},
        "excluded_components":["best_pa_tscmn_v3.pt","learned_state_classifier"],"files_sha256":hashes or {},
        "environment":{"python":None},"smoke_test":{"input":None,"expected_output":None}}


def test_bundle_validator_missing_example_files_hash_protocol_and_traversal(tmp_path):
    bundle=tmp_path/"pa_srank"; bundle.mkdir()
    (bundle/"manifest.example.json").write_text("{}",encoding="utf-8")
    status=validate_pa_srank_bundle(tmp_path)
    assert status["available"] is False and status["lifecycle_state"]=="research_not_frozen"
    (bundle/"manifest.json").write_text(json.dumps({"pipeline_type":"pa-srank"}),encoding="utf-8")
    assert "缺少字段" in " ".join(validate_pa_srank_bundle(tmp_path)["errors"])
    bad=manifest(); bad["components"]["preprocessing"]="../evil.json"
    (bundle/"manifest.json").write_text(json.dumps(bad),encoding="utf-8")
    assert "路径不安全" in " ".join(validate_pa_srank_bundle(tmp_path)["errors"])
    (bundle/"preprocess.json").write_bytes(b"{}")
    components=manifest()["components"]; components["preprocessing"]="preprocess.json"
    hashes={"preprocess.json":"0"*64}
    (bundle/"manifest.json").write_text(json.dumps(manifest(components=components,hashes=hashes)),encoding="utf-8")
    assert "不匹配" in " ".join(validate_pa_srank_bundle(tmp_path)["errors"])
    hashes["preprocess.json"]=hashlib.sha256(b"{}").hexdigest()
    (bundle/"manifest.json").write_text(json.dumps(manifest(components=components,hashes=hashes,protocol="wrong")),encoding="utf-8")
    assert "不兼容" in " ".join(validate_pa_srank_bundle(tmp_path)["errors"])
    (bundle/"manifest.json").write_text(json.dumps(manifest(components=components,hashes=hashes)),encoding="utf-8")
    assert validate_pa_srank_bundle(tmp_path)["available"] is True


def test_pa_srank_status_validate_and_execute_unavailable(client,db,monkeypatch,tmp_path):
    monkeypatch.setattr(settings,"pipeline_bundle_root",str(tmp_path))
    pair=create_pair(client); project,_=seed_project(db)
    status=client.get("/api/pipelines/pa-srank/status").json()
    assert status["available"] is False and status["lifecycle_state"]=="not_installed" and status["execution_enabled"] is False
    legacy=client.get("/api/models/pa-srank/status").json()
    assert legacy["deprecated"] is True and legacy["replacement"]=="/api/pipelines/pa-srank/status"
    validation=client.post(f"/api/projects/{project.id}/rankings/pa-srank/validate",json={"reference_pair_id":pair["id"],"task_type":"vulnerability_localization"})
    assert validation.status_code==200 and validation.json()["compatible_candidate_count"]==1
    assert validation.json()["input_protocol_version"]==PROTOCOL_VERSION
    assert validation.json()["output_protocol_version"]==OUTPUT_PROTOCOL_VERSION
    assert validation.json()["pipeline_status"]["available"] is False
    assert validation.json()["total_function_count"]==1
    assert validation.json()["compatible_candidate_count"]==1
    assert validation.json()["skipped_incompatible_count"]==0
    assert validation.json()["skipped_empty_code_count"]==0
    assert validation.json()["validation_warnings"]==[]
    assert db.query(RankResult).count()==0
    before_tasks=db.query(RankingTask).count(); before_results=db.query(RankResult).count()
    execution=client.post(f"/api/projects/{project.id}/rankings/pa-srank",json={"reference_pair_id":pair["id"],"task_type":"patch_localization","top_k":20})
    assert execution.status_code==503 and "runtime is unavailable" in execution.json()["detail"]
    assert db.query(RankingTask).count()==before_tasks+1 and db.query(RankResult).count()==before_results
    pa=next(item for item in client.get("/api/rankers").json() if item["ranker_type"]=="pa-srank")
    assert pa["available"] is False
    with pytest.raises(PipelineUnavailableError): PASRankAdapter().rank("fd","fp",[],"vulnerability_localization",10)


def test_output_protocol_forbids_labels_pair_side_and_cve():
    schema=PASRankOutput.model_json_schema()
    result_properties=schema["$defs"]["PASRankOutputResult"]["properties"]
    assert not ({"side","cve","pair","label","true_label"} & set(result_properties))
