import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app as runtime_app


BUNDLE = Path("/bundle")


def test_live_ready_metadata_and_fixed_smoke():
    with TestClient(runtime_app.app) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").json()["smoke_test_passed"] is True
        assert client.get("/metadata").json()["version"] == "1.0.0"
        payload = json.loads((BUNDLE / "smoke_test" / "input.json").read_text(encoding="utf-8"))
        expected = json.loads((BUNDLE / "smoke_test" / "expected_output.json").read_text(encoding="utf-8"))
        assert client.post("/rank", json=payload).json() == expected
        assert client.post("/rank", json=payload).json() == expected


def test_vulnerability_and_patch_are_supported():
    payload = json.loads((BUNDLE / "smoke_test" / "input.json").read_text(encoding="utf-8"))
    with TestClient(runtime_app.app) as client:
        assert client.post("/rank", json=payload).status_code == 200
        payload["task_type"] = "patch"
        assert client.post("/rank", json=payload).status_code == 200


def test_empty_candidates_and_duplicate_ids_are_rejected():
    payload = json.loads((BUNDLE / "smoke_test" / "input.json").read_text(encoding="utf-8"))
    with TestClient(runtime_app.app) as client:
        payload["candidates"] = []
        assert client.post("/rank", json=payload).status_code == 422
        payload = json.loads((BUNDLE / "smoke_test" / "input.json").read_text(encoding="utf-8"))
        payload["candidates"][1]["candidate_id"] = payload["candidates"][0]["candidate_id"]
        assert client.post("/rank", json=payload).status_code == 422
