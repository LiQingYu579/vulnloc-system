import hashlib
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from app.config import settings
from app.models import Project, SourceFile
from app.services.function_extractor import ParserInitializationError, create_parser


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def project_with_sources(client, files: dict[str, bytes]) -> dict:
    project = client.post("/api/projects", json={"name": "函数提取测试"}).json()
    response = client.post(
        f"/api/projects/{project['id']}/upload",
        files={"file": ("source.zip", make_zip(files), "application/zip")},
    )
    assert response.status_code == 200, response.text
    return project


def extract(client, project_id: int):
    return client.post(f"/api/projects/{project_id}/functions/extract")


def test_c_parser_smoke():
    tree = create_parser("C").parse(b"int add(int a, int b) { return a + b; }")
    assert not tree.root_node.has_error
    assert tree.root_node.named_children[0].type == "function_definition"


def test_cpp_parser_smoke():
    tree = create_parser("C++").parse(b"namespace demo { int add() { return 1; } }")
    assert not tree.root_node.has_error
    assert tree.root_node.named_children[0].type == "namespace_definition"


def test_parser_initialization_error_is_clear(monkeypatch):
    monkeypatch.setattr("app.services.function_extractor.tree_sitter_c.language", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(ParserInitializationError, match="无法初始化 Tree-sitter C 解析器"):
        create_parser("C")


def test_c_extracts_two_functions_but_not_prototype(client):
    source = b"int declared(int x);\nint add(int a,int b){return a+b;}\nstatic void run(void){ }\n"
    project = project_with_sources(client, {"main.c": source})
    response = extract(client, project["id"])
    assert response.status_code == 200, response.text
    assert response.json()["function_count"] == 2
    items = client.get(f"/api/projects/{project['id']}/functions").json()["items"]
    assert [item["name"] for item in items] == ["add", "run"]


def test_cpp_namespace_function_qualified_name(client):
    project = project_with_sources(client, {"demo.cpp": b"namespace demo { int add(){ return 1; } }"})
    assert extract(client, project["id"]).status_code == 200
    item = client.get(f"/api/projects/{project['id']}/functions").json()["items"][0]
    assert item["qualified_name"] == "demo::add"
    assert item["language"] == "C++"


def test_cpp_inline_class_method(client):
    project = project_with_sources(
        client,
        {"calculator.cpp": b"class Calculator { public: int multiply(int x){ return x * 2; } };"},
    )
    assert extract(client, project["id"]).status_code == 200
    item = client.get(f"/api/projects/{project['id']}/functions").json()["items"][0]
    assert item["name"] == "multiply"
    assert item["qualified_name"] == "Calculator::multiply"


def test_header_static_inline_function(client):
    project = project_with_sources(client, {"helpers.h": b"static inline int max2(int a,int b){ return a>b?a:b; }"})
    result = extract(client, project["id"]).json()
    assert result["function_count"] == 1
    item = client.get(f"/api/projects/{project['id']}/functions").json()["items"][0]
    assert item["name"] == "max2"
    assert item["language"] == "C"


def test_positions_code_and_stable_hash(client):
    code = "// 中文注释\n\nint add(int a, int b) {\n  return a + b;\n}\n"
    project = project_with_sources(client, {"unicode.c": code.encode("utf-8")})
    extract(client, project["id"])
    item = client.get(f"/api/projects/{project['id']}/functions").json()["items"][0]
    detail = client.get(f"/api/functions/{item['id']}").json()
    expected_code = "int add(int a, int b) {\n  return a + b;\n}"
    assert detail["start_line"] == 3
    assert detail["end_line"] == 5
    assert detail["code"] == expected_code
    assert detail["code_sha256"] == hashlib.sha256(expected_code.encode()).hexdigest()


def test_extract_missing_project_and_project_without_sources(client):
    assert extract(client, 999).status_code == 404
    project = client.post("/api/projects", json={"name": "empty"}).json()
    assert extract(client, project["id"]).status_code == 400


def test_repeated_extraction_is_idempotent(client):
    project = project_with_sources(client, {"main.c": b"int main(void){return 0;}"})
    first = extract(client, project["id"]).json()
    second = extract(client, project["id"]).json()
    listing = client.get(f"/api/projects/{project['id']}/functions").json()
    assert first["function_count"] == second["function_count"] == listing["total"] == 1


def test_reupload_clears_old_function_index(client):
    project = project_with_sources(client, {"main.c": b"int main(void){return 0;}"})
    assert extract(client, project["id"]).json()["function_count"] == 1
    response = client.post(
        f"/api/projects/{project['id']}/upload",
        files={"file": ("replacement.zip", make_zip({"empty.c": b"int declared(void);"}), "application/zip")},
    )
    assert response.status_code == 200
    listing = client.get(f"/api/projects/{project['id']}/functions").json()
    detail = client.get(f"/api/projects/{project['id']}").json()
    assert listing["total"] == 0
    assert detail["function_count"] == 0


def test_function_list_pagination_keyword_language_and_detail(client):
    project = project_with_sources(
        client,
        {
            "a.c": b"int alpha(){return 1;} int beta(){return 2;}",
            "b.cpp": b"int gamma(){return 3;}",
        },
    )
    extract(client, project["id"])
    page = client.get(f"/api/projects/{project['id']}/functions?skip=1&limit=1").json()
    assert page["total"] == 3
    assert len(page["items"]) == 1
    assert page["skip"] == 1 and page["limit"] == 1
    assert client.get(f"/api/projects/{project['id']}/functions?keyword=alp").json()["total"] == 1
    cpp = client.get(f"/api/projects/{project['id']}/functions?language=C%2B%2B").json()
    assert cpp["total"] == 1
    detail = client.get(f"/api/functions/{cpp['items'][0]['id']}")
    assert detail.status_code == 200
    assert detail.json()["code"] == "int gamma(){return 3;}"


def test_incomplete_file_keeps_reliable_function(client):
    source = b"int valid(){return 1;}\nint broken( {\n"
    project = project_with_sources(client, {"broken.c": source})
    result = extract(client, project["id"])
    assert result.status_code == 200
    assert result.json()["function_count"] == 1
    assert result.json()["warning_count"] >= 1


def test_dangerous_database_path_is_not_read(client, db, tmp_path):
    outside = tmp_path / "outside.c"
    outside.write_text("int stolen(){return 1;}", encoding="utf-8")
    source_root = Path(settings.storage_root) / "projects" / "danger" / "source"
    source_root.mkdir(parents=True, exist_ok=True)
    project = Project(name="danger", storage_path=str(source_root), source_file_count=1)
    db.add(project)
    db.flush()
    db.add(
        SourceFile(
            project_id=project.id,
            file_path="../../../../outside.c",
            language="C",
            size_bytes=outside.stat().st_size,
            line_count=1,
            sha256="0" * 64,
            content=None,
        )
    )
    db.commit()
    response = extract(client, project.id)
    assert response.status_code == 200
    assert response.json()["function_count"] == 0
    assert "越出项目目录" in response.json()["warnings"][0]
