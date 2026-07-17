from datetime import datetime

import httpx

from app.config import settings


def get_pa_srank_pipeline_status() -> dict:
    base = settings.pasrank_runtime_url.rstrip("/")
    try:
        response = httpx.get(f"{base}/metadata", timeout=3.0)
        response.raise_for_status()
        metadata = response.json()
        if metadata.get("status") != "ready" or metadata.get("smoke_test_passed") is not True:
            raise ValueError("PA-SRank runtime metadata is not ready")
    except (httpx.HTTPError, ValueError):
        return {
            "pipeline_type": "pa-srank", "display_name": "PA-SRank MegaVul",
            "available": False, "lifecycle_state": "not_installed", "execution_enabled": False,
            "pipeline_version": None, "input_protocol_version": "pa-srank-input-v1",
            "output_protocol_version": "pa-srank-output-v1", "supported_task_types": ["vulnerability", "patch"],
            "enabled_features": [], "disabled_features": [{"name": "semantic_reranker", "status": "disabled"}],
            "active_profile": None, "unavailable_reason": "PA-SRank assets are not installed or the optional runtime is unavailable",
            "errors": ["runtime_unavailable"], "warnings": [], "checked_at": datetime.now(),
            "runtime": "Python 3.8 isolated container", "smoke_test_passed": False,
            "score_semantics": "ranking_score",
        }
    return {
        "pipeline_type": "pa-srank", "display_name": metadata["display_name"],
        "available": True, "lifecycle_state": "ready", "execution_enabled": True,
        "pipeline_version": metadata["version"], "input_protocol_version": metadata["input_protocol"],
        "output_protocol_version": metadata["output_protocol"], "supported_task_types": metadata["supported_tasks"],
        "enabled_features": [
            {"name": "fd_fp_dual_matching", "status": "available"},
            {"name": "directional_difference", "status": "available"},
            {"name": "removed_added_diff_evidence", "status": "available"},
            {"name": "deterministic_ranking", "status": "available"},
        ],
        "disabled_features": [{"name": "semantic_reranker", "status": "disabled"}],
        "active_profile": metadata["profile"], "unavailable_reason": None,
        "errors": [], "warnings": [], "checked_at": datetime.now(),
        "runtime": metadata["runtime"], "smoke_test_passed": metadata["smoke_test_passed"],
        "score_semantics": "ranking_score",
    }
