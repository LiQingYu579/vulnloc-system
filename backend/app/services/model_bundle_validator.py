import hashlib
import json
from datetime import datetime
from pathlib import Path

from app.config import settings
from app.services.pa_srank_protocol import OUTPUT_PROTOCOL_VERSION, PROTOCOL_VERSION

PIPELINE_REASON = "PA-SRank 冻结资产未安装；公开仓库不包含这些资产"
TASK_TYPES = {"vulnerability_localization", "patch_localization"}
REQUIRED_FIELDS = {
    "bundle_format_version", "pipeline_type", "pipeline_name", "pipeline_version",
    "input_protocol_version", "output_protocol_version", "source_commit", "active_profile",
    "supported_task_types", "components", "profiles", "semantic_reranker",
    "excluded_components", "files_sha256", "environment", "smoke_test",
}
COMPONENTS = {
    "preprocessing", "feature_extractor", "diff_extractor", "ranking_engine",
    "token_unigram_vectorizer", "token_bigram_vectorizer", "char_ngram_vectorizer",
    "diff_fragment_vectorizer",
}
PLANNED_FEATURES = [
    "unified_preprocessing", "token_unigram", "token_bigram", "char_ngram",
    "fd_fp_dual_matching", "directional_difference", "removed_added_diff_evidence",
    "frozen_task_profile", "deterministic_ranking",
]


def _feature(name: str, status: str = "planned") -> dict:
    return {"name": name, "status": status}


def _status(**values) -> dict:
    defaults = {
        "pipeline_type": "pa-srank", "display_name": "PA-SRank Pipeline",
        "available": False, "lifecycle_state": "not_installed",
        "execution_enabled": False, "pipeline_version": None,
        "input_protocol_version": PROTOCOL_VERSION,
        "output_protocol_version": OUTPUT_PROTOCOL_VERSION,
        "supported_task_types": sorted(TASK_TYPES),
        "enabled_features": [_feature(name) for name in PLANNED_FEATURES],
        "disabled_features": [_feature("semantic_reranker", "disabled"), _feature("learned_state_classifier", "disabled")],
        "active_profile": None, "unavailable_reason": PIPELINE_REASON,
        "errors": [], "warnings": [], "checked_at": datetime.now(),
    }
    defaults.update(values)
    return defaults


def _safe_component_path(bundle: Path, raw: object, label: str, errors: list[str]) -> Path | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw:
        errors.append(f"{label} 路径无效")
        return None
    relative = Path(raw)
    if relative.is_absolute() or ".." in relative.parts:
        errors.append(f"{label} 路径不安全")
        return None
    resolved = (bundle / relative).resolve()
    try:
        resolved.relative_to(bundle)
    except ValueError:
        errors.append(f"{label} 必须位于流水线资产包根目录")
        return None
    return resolved


def validate_pa_srank_bundle(bundle_root: Path | None = None) -> dict:
    root = (bundle_root or Path(settings.pipeline_bundle_root)).resolve()
    bundle = (root / "pa_srank").resolve()
    try:
        bundle.relative_to(root)
    except ValueError:
        return _status(lifecycle_state="validation_failed", errors=["流水线资产包目录越界"])
    manifest_path = bundle / "manifest.json"
    if not manifest_path.is_file():
        return _status()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _status(lifecycle_state="validation_failed", errors=["manifest.json 不是有效 JSON"])
    if not isinstance(manifest, dict):
        return _status(lifecycle_state="validation_failed", errors=["manifest 根结构必须是对象"])

    errors: list[str] = []
    missing = sorted(REQUIRED_FIELDS - set(manifest))
    if missing:
        errors.append("manifest 缺少字段：" + ", ".join(missing))
    unknown = sorted(set(manifest) - REQUIRED_FIELDS)
    if unknown:
        errors.append("manifest 包含未允许字段：" + ", ".join(unknown))
    if manifest.get("bundle_format_version") != "1.0": errors.append("bundle_format_version 必须为 1.0")
    if manifest.get("pipeline_type") != "pa-srank": errors.append("pipeline_type 必须为 pa-srank")
    if manifest.get("input_protocol_version") != PROTOCOL_VERSION: errors.append("input_protocol_version 不兼容")
    if manifest.get("output_protocol_version") != OUTPUT_PROTOCOL_VERSION: errors.append("output_protocol_version 不兼容")
    task_types = manifest.get("supported_task_types") if isinstance(manifest.get("supported_task_types"), list) else []
    if not task_types or not set(task_types).issubset(TASK_TYPES): errors.append("supported_task_types 无效")
    components = manifest.get("components") if isinstance(manifest.get("components"), dict) else {}
    if set(components) != COMPONENTS: errors.append("components 字段不完整或包含未知组件")
    semantic = manifest.get("semantic_reranker") if isinstance(manifest.get("semantic_reranker"), dict) else {}
    if semantic.get("enabled") is not False: errors.append("semantic_reranker 第一版必须 disabled")

    hashes = manifest.get("files_sha256") if isinstance(manifest.get("files_sha256"), dict) else {}
    paths: dict[str, Path] = {}
    for key, raw in components.items():
        path = _safe_component_path(bundle, raw, f"components.{key}", errors)
        if path is not None: paths[key] = path
    semantic_path = _safe_component_path(bundle, semantic.get("path"), "semantic_reranker.path", errors)
    if semantic_path is not None: paths["semantic_reranker"] = semantic_path
    for key, path in paths.items():
        if path.suffix.lower() == ".pt":
            errors.append(f"{key} 不允许使用 .pt 资产")
            continue
        if not path.is_file():
            errors.append(f"{key} 文件不存在")
            continue
        expected = hashes.get(path.relative_to(bundle).as_posix())
        if not isinstance(expected, str) or len(expected) != 64:
            errors.append(f"files_sha256 缺少 {path.relative_to(bundle).as_posix()}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual.lower() != expected.lower(): errors.append(f"{key} SHA-256 不匹配")

    if errors:
        return _status(lifecycle_state="validation_failed", pipeline_version=manifest.get("pipeline_version"),
            active_profile=manifest.get("active_profile"), supported_task_types=task_types, errors=errors,
            unavailable_reason="PA-SRank 流水线资产包验证失败")
    return _status(available=True, lifecycle_state="ready", execution_enabled=True,
        pipeline_version=manifest.get("pipeline_version"), active_profile=manifest.get("active_profile"),
        supported_task_types=task_types, unavailable_reason=None)


def get_pa_srank_status() -> dict:
    return validate_pa_srank_bundle()
