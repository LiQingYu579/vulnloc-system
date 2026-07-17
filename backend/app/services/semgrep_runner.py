import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from time import perf_counter

from app.config import settings

logger = logging.getLogger(__name__)


class SemgrepError(RuntimeError): pass
class SemgrepUnavailableError(SemgrepError): pass
class SemgrepTimeoutError(SemgrepError): pass
class SemgrepOutputError(SemgrepError): pass


@dataclass(frozen=True)
class SemgrepAvailability:
    available: bool
    version: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class ParsedFinding:
    rule_id: str
    path: str
    message: str
    severity: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    code_snippet: str | None
    fingerprint: str
    metadata: dict


@dataclass(frozen=True)
class SemgrepParsedResult:
    findings: list[ParsedFinding]
    files_scanned: int
    version: str | None
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SemgrepExecutionResult:
    payload: dict
    version: str | None
    duration_ms: int


def _semgrep_env() -> dict[str, str]:
    return {
        **os.environ,
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }


def check_semgrep_available() -> SemgrepAvailability:
    if not settings.semgrep_enabled:
        return SemgrepAvailability(False, reason="Semgrep 已被配置禁用")
    if shutil.which(settings.semgrep_command) is None:
        return SemgrepAvailability(False, reason="未找到 Semgrep CLI，请安装 requirements-semgrep.txt")
    try:
        result = subprocess.run(
            [settings.semgrep_command, "--version"],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env=_semgrep_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return SemgrepAvailability(False, reason=f"Semgrep CLI 不可用：{exc}")
    version = (result.stdout or result.stderr).strip().splitlines()[0][:64] if result.returncode == 0 else None
    return SemgrepAvailability(result.returncode == 0, version, None if result.returncode == 0 else "Semgrep 版本检查失败")


def _validate_source_root(project_source_root: Path, project_id: int | None = None) -> Path:
    root = project_source_root.resolve()
    if project_id is None:
        try:
            project_id = int(root.parent.name)
        except ValueError as exc:
            raise SemgrepError("扫描目标不在受控项目的 source 目录内") from exc
    expected = (Path(settings.storage_root).resolve() / "projects" / str(project_id) / "source").resolve()
    if root != expected or not root.is_dir():
        raise SemgrepError("扫描目标不在受控项目 source 目录内")
    return root


def build_semgrep_command(project_source_root: Path, output_file: Path, project_id: int | None = None) -> list[str]:
    root = _validate_source_root(project_source_root, project_id)
    rules = Path(settings.semgrep_rules_path).resolve()
    if not rules.exists():
        raise SemgrepError("Semgrep 本地规则目录不存在")
    return [settings.semgrep_command, "scan", "--config", str(rules), "--json", "--output", str(output_file.resolve()),
            "--metrics=off", "--disable-version-check", "--project-root", str(root),
            "--timeout", str(settings.semgrep_rule_timeout_seconds),
            "--max-target-bytes", str(settings.semgrep_max_target_bytes), "--max-memory", str(settings.semgrep_max_memory_mb),
            "--jobs", str(settings.semgrep_jobs), "--exclude", ".git", "--exclude", "node_modules", "--exclude", "build",
            "--exclude", "dist", "--exclude", "target", "."]


def _portable_relative_path(raw_path: str, source_root: Path) -> str:
    text = raw_path.replace("\\", "/")
    candidate = Path(raw_path)
    if candidate.is_absolute():
        resolved = candidate.resolve()
        if resolved != source_root and source_root not in resolved.parents:
            raise SemgrepOutputError("Semgrep 返回了项目 source 目录以外的文件路径")
        return resolved.relative_to(source_root).as_posix()
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts:
        raise SemgrepOutputError("Semgrep 返回了不安全的文件路径")
    return path.as_posix().lstrip("./")


def _sanitize_payload_paths(payload: dict, source_root: Path, rules_path: Path) -> dict:
    def redact(value):
        if isinstance(value, dict):
            return {key: redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, str):
            sanitized = value
            for absolute, replacement in ((str(source_root), "."), (source_root.as_posix(), "."),
                                          (str(rules_path), "<local-rules>"), (rules_path.as_posix(), "<local-rules>")):
                sanitized = sanitized.replace(absolute, replacement)
            return sanitized
        return value

    sanitized = redact(payload)
    paths = sanitized.get("paths")
    if isinstance(paths, dict) and isinstance(paths.get("scanned"), list):
        paths["scanned"] = [_portable_relative_path(str(path), source_root) for path in payload["paths"]["scanned"]]
    results = sanitized.get("results")
    if isinstance(results, list):
        for original, item in zip(payload.get("results", []), results):
            if isinstance(original, dict) and isinstance(item, dict) and "path" in original:
                item["path"] = _portable_relative_path(str(original["path"]), source_root)
    return sanitized


def run_semgrep_scan(project_source_root: Path, output_file: Path, project_id: int | None = None) -> SemgrepExecutionResult:
    availability = check_semgrep_available()
    if not availability.available:
        raise SemgrepUnavailableError(availability.reason or "Semgrep 不可用")
    root = _validate_source_root(project_source_root, project_id)
    command = build_semgrep_command(root, output_file, project_id)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    started = perf_counter()
    env = _semgrep_env()
    try:
        result = subprocess.run(command, shell=False, cwd=str(root), env=env, capture_output=True,
                                text=True, encoding="utf-8", errors="replace",
                                timeout=settings.semgrep_scan_timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        raise SemgrepTimeoutError("Semgrep 扫描超时") from exc
    except OSError as exc:
        raise SemgrepUnavailableError("无法启动 Semgrep CLI") from exc
    stderr = (result.stderr or "")[:8192]
    if result.returncode != 0:
        raise SemgrepError(f"Semgrep 执行失败：{stderr or '未知错误'}")
    if not output_file.exists() or output_file.stat().st_size > settings.semgrep_output_max_bytes:
        raise SemgrepOutputError("Semgrep 输出缺失或超过大小限制")
    try:
        payload = json.loads(output_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SemgrepOutputError("Semgrep 输出不是有效 JSON") from exc
    payload = _sanitize_payload_paths(payload, root, Path(settings.semgrep_rules_path).resolve())
    output_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return SemgrepExecutionResult(payload, availability.version, round((perf_counter() - started) * 1000))


def _fingerprint(data: dict, rule_id: str, path: str, start: dict, end: dict, message: str) -> str:
    supplied = data.get("fingerprint")
    if isinstance(supplied, str) and supplied:
        return supplied[:128]
    raw = f"{rule_id}|{path}|{start.get('line')}:{start.get('col')}|{end.get('line')}:{end.get('col')}|{message}"
    return hashlib.sha256(raw.encode()).hexdigest()


def normalize_rule_id(check_id: str, metadata: dict) -> str:
    canonical = metadata.get("canonical_rule_id")
    if isinstance(canonical, str) and re.fullmatch(r"vulnloc\.[A-Za-z0-9_.-]+", canonical):
        return canonical
    stable = re.search(r"(vulnloc\.[A-Za-z0-9_.-]+)$", check_id)
    if stable:
        return stable.group(1)
    leaf = re.split(r"[\\/:]", check_id)[-1].split(".")[-1]
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", leaf).strip("-") or "unknown-rule"
    return f"semgrep.{cleaned[:128]}"


def parse_semgrep_json(payload: dict) -> SemgrepParsedResult:
    if not isinstance(payload, dict) or not isinstance(payload.get("results", []), list):
        raise SemgrepOutputError("Semgrep JSON 根结构无效")
    warnings: list[str] = []
    findings: list[ParsedFinding] = []
    seen: set[str] = set()
    for index, item in enumerate(payload.get("results", [])):
        try:
            extra = item.get("extra") or {}; start = item.get("start") or {}; end = item.get("end") or {}
            check_id = str(item["check_id"]); path = str(item["path"]).replace("\\", "/")
            message = str(extra.get("message") or "Semgrep 规则命中，建议人工审计")
            metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
            rule_id = normalize_rule_id(check_id, metadata)
            if not check_id or not path or int(start.get("line", 0)) < 1:
                raise ValueError("缺少规则、路径或位置")
            allowed = {k: metadata[k] for k in ("category", "technology", "confidence", "cwe", "references", "canonical_rule_id") if k in metadata}
            fp = _fingerprint(extra, rule_id, path, start, end, message)
            if fp in seen: continue
            seen.add(fp)
            findings.append(ParsedFinding(rule_id, path, message, str(extra.get("severity") or "INFO").upper(),
                int(start.get("line", 1)), int(start.get("col", 1)), int(end.get("line", start.get("line", 1))),
                int(end.get("col", start.get("col", 1))), str(extra.get("lines"))[:4000] if extra.get("lines") else None,
                fp, allowed))
        except Exception as exc:
            warnings.append(f"第 {index + 1} 条 finding 无效，已跳过：{exc}")
    for error in payload.get("errors", []) if isinstance(payload.get("errors", []), list) else []:
        warnings.append(str(error.get("message") if isinstance(error, dict) else error)[:500])
    scanned = payload.get("paths", {}).get("scanned", []) if isinstance(payload.get("paths"), dict) else []
    unique_scanned = {
        PurePosixPath(str(path).replace("\\", "/")).as_posix().lstrip("./")
        for path in scanned
    } if isinstance(scanned, list) else set()
    unique_scanned.discard("")
    return SemgrepParsedResult(findings, len(unique_scanned), str(payload.get("version"))[:64] if payload.get("version") else None, warnings)
