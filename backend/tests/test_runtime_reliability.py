from pathlib import Path

from sqlalchemy.exc import OperationalError

from app.database import build_engine_options, get_db
from app.main import app


def test_live_and_legacy_health_do_not_require_database(client):
    assert client.get("/api/health/live").status_code == 200
    assert client.get("/api/health").status_code == 200


def test_ready_checks_database(client):
    response = client.get("/api/health/ready")
    assert response.status_code == 200
    assert response.json()["database"] == "sqlite"


def test_ready_returns_503_when_database_is_unavailable(client):
    class BrokenSession:
        def execute(self, _statement):
            raise OperationalError("SELECT 1", {}, Exception("offline"))

    def broken_db():
        yield BrokenSession()

    app.dependency_overrides[get_db] = broken_db
    try:
        response = client.get("/api/health/ready")
    finally:
        app.dependency_overrides.pop(get_db, None)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "SERVICE_UNAVAILABLE"


def test_request_id_is_generated_and_propagated(client):
    generated = client.get("/api/health/live")
    assert generated.headers["X-Request-ID"]
    custom = client.get("/api/health/live", headers={"X-Request-ID": "stage8-test-123"})
    assert custom.headers["X-Request-ID"] == "stage8-test-123"


def test_not_found_uses_unified_error(client):
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.json()["error"] == {
        "code": "NOT_FOUND",
        "message": "Not Found",
        "details": None,
        "request_id": response.headers["X-Request-ID"],
    }


def test_database_engine_options_are_backend_specific():
    assert build_engine_options("sqlite:///test.db") == {"connect_args": {"check_same_thread": False}}
    mysql = build_engine_options("mysql+pymysql://user:secret@mysql/db?charset=utf8mb4")
    assert mysql == {"pool_pre_ping": True}
    assert "connect_args" not in mysql


def test_application_startup_does_not_create_schema():
    source = Path("app/main.py").read_text(encoding="utf-8")
    assert "metadata.create_all" not in source
