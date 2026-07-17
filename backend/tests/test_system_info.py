import json

from app.api import system_info as system_info_api


READY = {
    "lifecycle_state": "ready", "execution_enabled": True, "pipeline_version": "1.0.0",
    "supported_task_types": ["vulnerability", "patch"], "smoke_test_passed": True,
}


def test_system_info_returns_real_pa_srank_metadata(client, monkeypatch):
    monkeypatch.setattr(system_info_api, "get_pa_srank_pipeline_status", lambda: READY)
    response = client.get("/api/system/info")
    assert response.status_code == 200
    data = response.json()
    assert data["system_name"] == "VulnLoc" and data["system_version"] == "1.0.0"
    assert data["services"]["pa_srank"] == {
        "status": "ready", "name": "PA-SRank MegaVul", "version": "1.0.0",
        "runtime": "Python 3.8 isolated container", "supported_tasks": ["vulnerability", "patch"],
        "score_type": "ranking_score", "smoke_test_passed": True,
        "semantic_rerank_enabled": False, "gpu_required": False,
    }


def test_system_info_safely_degrades_when_runtime_is_unavailable(client, monkeypatch):
    unavailable = {**READY, "lifecycle_state": "not_installed", "execution_enabled": False,
                   "pipeline_version": None, "smoke_test_passed": False}
    monkeypatch.setattr(system_info_api, "get_pa_srank_pipeline_status", lambda: unavailable)
    data = client.get("/api/system/info").json()
    assert data["services"]["pa_srank"]["status"] == "unavailable"
    assert data["services"]["pa_srank"]["version"] is None
    serialized = json.dumps(data).lower()
    for sensitive in ("password", "secret", "database_url", "pasrank_runtime_url", "traceback", "c:\\", "/app/"):
        assert sensitive not in serialized
