import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from time import perf_counter

import tree_sitter_c
import tree_sitter_cpp
from sqlalchemy import delete
from sqlalchemy.orm import Session
from tree_sitter import Language, Node, Parser

from app.config import settings
from app.models import Function, Project, SourceFile
from app.schemas import FunctionExtractionResult
from app.services.source_file_service import _decode_source


class ParserInitializationError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExtractedFunction:
    project_id: int
    source_file_id: int
    name: str
    qualified_name: str
    signature: str
    return_type: str | None
    language: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    start_byte: int
    end_byte: int
    line_count: int
    code: str
    code_sha256: str
    parse_status: str = "extracted"


def create_parser(language: str) -> Parser:
    try:
        grammar = tree_sitter_c.language() if language == "C" else tree_sitter_cpp.language()
        return Parser(Language(grammar))
    except Exception as exc:
        raise ParserInitializationError(f"无法初始化 Tree-sitter {language} 解析器：{exc}") from exc


def _node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8")


def _find_function_declarator(node: Node) -> Node | None:
    if node.type == "function_declarator":
        return node
    declarator = node.child_by_field_name("declarator")
    if declarator is not None:
        result = _find_function_declarator(declarator)
        if result is not None:
            return result
    for child in node.named_children:
        result = _find_function_declarator(child)
        if result is not None:
            return result
    return None


def _declarator_name(node: Node, source: bytes) -> tuple[str, str] | None:
    if node.type in {"identifier", "field_identifier", "destructor_name", "operator_name"}:
        text = _node_text(node, source).strip()
        return text, text
    if node.type in {"qualified_identifier", "scoped_identifier"}:
        qualified = re.sub(r"\s*::\s*", "::", _node_text(node, source).strip())
        terminal = node.child_by_field_name("name")
        if terminal is not None:
            terminal_result = _declarator_name(terminal, source)
            if terminal_result is not None:
                return terminal_result[0], qualified
        return qualified.rsplit("::", 1)[-1], qualified

    declarator = node.child_by_field_name("declarator")
    if declarator is not None:
        result = _declarator_name(declarator, source)
        if result is not None:
            return result
    for child in reversed(node.named_children):
        result = _declarator_name(child, source)
        if result is not None:
            return result
    return None


def _scope_names(node: Node, source: bytes) -> list[str]:
    scopes: list[str] = []
    parent = node.parent
    while parent is not None:
        if parent.type in {"namespace_definition", "class_specifier", "struct_specifier"}:
            name_node = parent.child_by_field_name("name")
            if name_node is not None:
                name = _node_text(name_node, source).strip()
                if name:
                    scopes.append(name)
        parent = parent.parent
    return list(reversed(scopes))


def _error_count(node: Node) -> int:
    count = 1 if node.type == "ERROR" or node.is_missing else 0
    return count + sum(_error_count(child) for child in node.named_children)


def _parse_source(source: bytes, language: str, is_header: bool) -> tuple[Node, str, int]:
    preferred = "C" if is_header and language != "C++" else language
    if preferred not in {"C", "C++"}:
        preferred = "C"
    parser = create_parser(preferred)
    root = parser.parse(source).root_node
    errors = _error_count(root)
    if is_header and preferred == "C" and errors:
        cpp_root = create_parser("C++").parse(source).root_node
        cpp_errors = _error_count(cpp_root)
        if cpp_errors < errors:
            return cpp_root, "C++", cpp_errors
    return root, preferred, errors


def _read_source(project: Project, source_file: SourceFile) -> bytes:
    if source_file.content is not None:
        return source_file.content.encode("utf-8")
    if not project.storage_path:
        raise ValueError("项目源码存储路径为空")
    source_root = Path(project.storage_path).resolve()
    target = (source_root / source_file.file_path).resolve()
    if target == source_root or source_root not in target.parents:
        raise ValueError("源文件路径越出项目目录")
    data = target.read_bytes()
    return _decode_source(data).encode("utf-8")


def _effective_start_node(function_node: Node) -> Node:
    current = function_node
    while current.parent is not None and current.parent.type == "template_declaration":
        current = current.parent
    return current


def _extract_from_tree(
    root: Node,
    source: bytes,
    *,
    project_id: int,
    source_file_id: int,
    language: str,
) -> list[ExtractedFunction]:
    extracted: list[ExtractedFunction] = []

    def visit(node: Node) -> None:
        if node.type == "lambda_expression":
            return
        if node.type == "function_definition":
            if node.has_error:
                return
            body = node.child_by_field_name("body")
            declarator = node.child_by_field_name("declarator")
            if body is None or declarator is None:
                return
            function_declarator = _find_function_declarator(declarator)
            if function_declarator is None:
                return
            name_node = function_declarator.child_by_field_name("declarator")
            if name_node is None:
                return
            names = _declarator_name(name_node, source)
            if names is None:
                return
            name, declarator_qualified = names
            scopes = _scope_names(node, source)
            if "::" in declarator_qualified:
                namespace_scopes = []
                parent = node.parent
                while parent is not None:
                    if parent.type == "namespace_definition":
                        scope_node = parent.child_by_field_name("name")
                        if scope_node is not None:
                            namespace_scopes.append(_node_text(scope_node, source).strip())
                    parent = parent.parent
                namespace_scopes.reverse()
                qualified_name = "::".join([*namespace_scopes, declarator_qualified])
            else:
                qualified_name = "::".join([*scopes, name]) if scopes else name

            effective_node = _effective_start_node(node)
            code = _node_text(effective_node, source)
            normalized_code = code.replace("\r\n", "\n").replace("\r", "\n")
            signature = source[effective_node.start_byte : body.start_byte].decode("utf-8").rstrip()
            return_node = node.child_by_field_name("type")
            return_type = _node_text(return_node, source).strip() if return_node is not None else None
            extracted.append(
                ExtractedFunction(
                    project_id=project_id,
                    source_file_id=source_file_id,
                    name=name,
                    qualified_name=qualified_name or name,
                    signature=signature,
                    return_type=return_type,
                    language=language,
                    start_line=effective_node.start_point.row + 1,
                    end_line=effective_node.end_point.row + 1,
                    start_column=effective_node.start_point.column + 1,
                    end_column=effective_node.end_point.column + 1,
                    start_byte=effective_node.start_byte,
                    end_byte=effective_node.end_byte,
                    line_count=effective_node.end_point.row - effective_node.start_point.row + 1,
                    code=code,
                    code_sha256=hashlib.sha256(normalized_code.encode("utf-8")).hexdigest(),
                )
            )
            return
        for child in node.named_children:
            visit(child)

    visit(root)
    return extracted


def extract_project_functions(
    db: Session,
    project: Project,
    source_files: list[SourceFile],
) -> FunctionExtractionResult:
    started = perf_counter()
    candidates: list[ExtractedFunction] = []
    warnings: list[str] = []
    parsed_file_count = 0
    skipped_file_count = 0
    max_file_bytes = settings.max_parse_file_size_mb * 1024 * 1024
    reached_limit = False

    for source_file in source_files:
        if source_file.size_bytes > max_file_bytes:
            skipped_file_count += 1
            warnings.append(f"{source_file.file_path} 超过 {settings.max_parse_file_size_mb} MB，已跳过")
            continue
        try:
            source = _read_source(project, source_file)
            suffix = Path(source_file.file_path).suffix.lower()
            is_header = suffix == ".h"
            requested_language = "C" if suffix == ".c" else "C++"
            if is_header:
                requested_language = source_file.language
            root, parsed_language, error_count = _parse_source(source, requested_language, is_header)
            file_functions = _extract_from_tree(
                root,
                source,
                project_id=project.id,
                source_file_id=source_file.id,
                language=parsed_language,
            )
            remaining = settings.max_functions_per_project - len(candidates)
            if len(file_functions) > remaining:
                candidates.extend(file_functions[:remaining])
                warnings.append(f"项目函数数量达到上限（{settings.max_functions_per_project}），已停止继续提取")
                reached_limit = True
            else:
                candidates.extend(file_functions)
            parsed_file_count += 1
            if error_count:
                warnings.append(f"{source_file.file_path} 含 {error_count} 个不完整语法节点，已保留可靠函数")
        except ParserInitializationError:
            raise
        except Exception as exc:
            skipped_file_count += 1
            warnings.append(f"{source_file.file_path} 解析失败：{exc}")
        if reached_limit:
            break

    if reached_limit:
        skipped_file_count += len(source_files) - parsed_file_count - skipped_file_count

    try:
        db.execute(delete(Function).where(Function.project_id == project.id))
        db.add_all([Function(**candidate.__dict__) for candidate in candidates])
        project.function_count = len(candidates)
        project.updated_at = datetime.now()
        db.commit()
    except Exception:
        db.rollback()
        raise

    duration_ms = round((perf_counter() - started) * 1000)
    return FunctionExtractionResult(
        project_id=project.id,
        source_file_count=len(source_files),
        parsed_file_count=parsed_file_count,
        skipped_file_count=skipped_file_count,
        function_count=len(candidates),
        warning_count=len(warnings),
        warnings=warnings,
        duration_ms=duration_ms,
    )
