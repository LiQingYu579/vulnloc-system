from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from app.config import settings
from app.models import SourceFile


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def create_project(client, name: str = "示例项目") -> dict:
    response = client.post("/api/projects", json={"name": name, "description": "C/C++ 示例"})
    assert response.status_code == 201
    return response.json()


def upload_zip(client, project_id: int, data: bytes, filename: str = "source.zip"):
    return client.post(
        f"/api/projects/{project_id}/upload",
        files={"file": (filename, data, "application/zip")},
    )


def test_create_project(client):
    project = create_project(client)
    assert project["name"] == "示例项目"
    assert project["source_file_count"] == 0
    assert project["function_count"] == 0


def test_list_projects_newest_first(client):
    first = create_project(client, "first")
    second = create_project(client, "second")
    response = client.get("/api/projects")
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == [second["id"], first["id"]]


def test_missing_project_returns_404(client):
    assert client.get("/api/projects/999").status_code == 404
    assert client.get("/api/projects/999/files").status_code == 404


def test_reject_non_zip_extension(client):
    project = create_project(client)
    response = upload_zip(client, project["id"], b"not zip", "source.txt")
    assert response.status_code == 400


def test_upload_main_c_and_query_files(client):
    project = create_project(client)
    response = upload_zip(client, project["id"], make_zip({"src/main.c": b"int main(void) {\n return 0;\n}\n"}))
    assert response.status_code == 200, response.text
    assert response.json()["source_file_count"] == 1

    files = client.get(f"/api/projects/{project['id']}/files").json()
    assert len(files) == 1
    assert files[0]["file_path"] == "src/main.c"
    assert files[0]["language"] == "C"
    assert len(files[0]["sha256"]) == 64


def test_reject_zip_slip(client):
    project = create_project(client)
    response = upload_zip(client, project["id"], make_zip({"../evil.txt": b"bad"}))
    assert response.status_code == 400
    assert "不安全" in response.json()["detail"]


def test_reupload_replaces_source_files(client, db):
    project = create_project(client)
    archive = make_zip({"main.c": b"int main() {}\n"})
    assert upload_zip(client, project["id"], archive).status_code == 200
    assert upload_zip(client, project["id"], archive).status_code == 200
    assert db.query(SourceFile).filter(SourceFile.project_id == project["id"]).count() == 1


def test_failed_reupload_preserves_existing_sources(client):
    project = create_project(client)
    assert upload_zip(client, project["id"], make_zip({"main.c": b"int main() {}\n"})).status_code == 200
    assert upload_zip(client, project["id"], make_zip({"../evil.txt": b"bad"})).status_code == 400
    files = client.get(f"/api/projects/{project['id']}/files").json()
    assert [item["file_path"] for item in files] == ["main.c"]


def test_reject_member_count_limit(client, monkeypatch):
    project = create_project(client)
    monkeypatch.setattr(settings, "max_zip_members", 1)
    response = upload_zip(client, project["id"], make_zip({"a.c": b"a", "b.c": b"b"}))
    assert response.status_code == 400
    assert "成员数量" in response.json()["detail"]


def test_reject_total_size_limit(client, monkeypatch):
    project = create_project(client)
    monkeypatch.setattr(settings, "max_extracted_size_bytes", 3)
    response = upload_zip(client, project["id"], make_zip({"main.c": b"1234"}))
    assert response.status_code == 400
    assert "总大小" in response.json()["detail"]
