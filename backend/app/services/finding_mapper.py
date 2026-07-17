from pathlib import Path, PurePosixPath

from app.models import Function, SourceFile
from app.services.semgrep_runner import ParsedFinding


def normalize_finding_path(raw_path: str, source_root: Path) -> str:
    text = raw_path.replace("\\", "/")
    root = source_root.resolve()
    candidate = Path(text)
    if candidate.is_absolute():
        resolved = candidate.resolve()
        if root not in resolved.parents:
            raise ValueError("finding 路径越出项目目录")
        text = resolved.relative_to(root).as_posix()
    else:
        parts = list(PurePosixPath(text).parts)
        if "source" in parts:
            parts = parts[parts.index("source") + 1:]
        path = PurePosixPath(*parts)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("finding 路径不安全")
        text = path.as_posix().lstrip("./")
    if not text: raise ValueError("finding 路径为空")
    return text


def map_finding(finding: ParsedFinding, source_root: Path, source_files: list[SourceFile], functions: list[Function]):
    path = normalize_finding_path(finding.path, source_root)
    source_file = next((item for item in source_files if item.file_path.replace("\\", "/") == path), None)
    function = None
    if source_file:
        candidates = [item for item in functions if item.source_file_id == source_file.id and
                      item.start_line <= finding.start_line and
                      (item.end_line >= finding.end_line or item.end_line >= finding.start_line)]
        if candidates:
            function = min(candidates, key=lambda item: (item.end_line - item.start_line, item.id or 0))
    return path, source_file, function
