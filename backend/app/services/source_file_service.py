import hashlib
from dataclasses import dataclass
from pathlib import Path


SOURCE_EXTENSIONS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hxx"}
IGNORED_DIRECTORIES = {
    ".git",
    ".svn",
    "node_modules",
    "build",
    "dist",
    "target",
    "__pycache__",
    ".idea",
    ".vscode",
}


@dataclass(frozen=True)
class DiscoveredSourceFile:
    file_path: str
    language: str
    size_bytes: int
    line_count: int
    sha256: str
    content: str | None


def _language_for(path: Path) -> str:
    if path.suffix.lower() == ".c":
        return "C"
    if path.suffix.lower() in {".h", ".hpp", ".hxx"}:
        return "Header"
    return "C++"


def _decode_source(data: bytes) -> str:
    for encoding in ("utf-8", "utf-8-sig", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def list_supported_source_files(source_root: Path) -> list[Path]:
    """Return analyzable files using the upload discovery ignore policy."""
    results: list[Path] = []
    if not source_root.is_dir():
        return results
    for path in sorted(source_root.rglob("*")):
        relative = path.relative_to(source_root)
        if any(part in IGNORED_DIRECTORIES for part in relative.parts[:-1]):
            continue
        if path.is_file() and path.suffix.lower() in SOURCE_EXTENSIONS:
            results.append(path)
    return results


def discover_source_files(source_root: Path, max_content_bytes: int) -> tuple[list[DiscoveredSourceFile], list[str]]:
    results: list[DiscoveredSourceFile] = []
    warnings: list[str] = []
    for path in list_supported_source_files(source_root):
        relative = path.relative_to(source_root)
        data = path.read_bytes()
        text = _decode_source(data)
        relative_path = relative.as_posix()
        content = text
        if len(data) > max_content_bytes:
            content = None
            warnings.append(f"{relative_path} 超过 {max_content_bytes} 字节，已仅保存元数据")
        results.append(
            DiscoveredSourceFile(
                file_path=relative_path,
                language=_language_for(path),
                size_bytes=len(data),
                line_count=len(text.splitlines()),
                sha256=hashlib.sha256(data).hexdigest(),
                content=content,
            )
        )
    return results, warnings
