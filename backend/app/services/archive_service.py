import shutil
import stat
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile, ZipInfo


class ArchiveValidationError(ValueError):
    pass


def _safe_member_path(member: ZipInfo, destination: Path) -> Path | None:
    raw_name = member.filename.replace("\\", "/")
    if not raw_name or "\x00" in raw_name:
        raise ArchiveValidationError("ZIP 包含无效文件名")

    path = PurePosixPath(raw_name)
    if path.is_absolute() or any(part in {"..", ""} for part in path.parts):
        raise ArchiveValidationError(f"ZIP 成员路径不安全：{member.filename}")
    if path.parts and ":" in path.parts[0]:
        raise ArchiveValidationError(f"ZIP 成员包含 Windows 盘符：{member.filename}")

    unix_mode = (member.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(unix_mode)
    if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
        raise ArchiveValidationError(f"ZIP 包含符号链接或特殊文件：{member.filename}")
    if member.flag_bits & 0x1:
        raise ArchiveValidationError("不支持加密 ZIP 成员")
    if member.is_dir():
        return None

    root = destination.resolve()
    target = destination.joinpath(*path.parts).resolve()
    if target != root and root not in target.parents:
        raise ArchiveValidationError(f"ZIP 成员路径越界：{member.filename}")
    return target


def safe_extract_zip(
    archive_path: Path,
    destination: Path,
    *,
    max_members: int,
    max_total_size: int,
) -> None:
    try:
        with ZipFile(archive_path) as archive:
            members = archive.infolist()
            if len(members) > max_members:
                raise ArchiveValidationError(f"ZIP 成员数量超过限制（{max_members}）")
            if sum(member.file_size for member in members) > max_total_size:
                raise ArchiveValidationError(f"ZIP 解压后总大小超过限制（{max_total_size} 字节）")

            checked = [(member, _safe_member_path(member, destination)) for member in members]
            destination.mkdir(parents=True, exist_ok=False)
            extracted_size = 0
            for member, target in checked:
                if target is None:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target.open("wb") as output:
                    while chunk := source.read(1024 * 1024):
                        extracted_size += len(chunk)
                        if extracted_size > max_total_size:
                            raise ArchiveValidationError(
                                f"ZIP 解压后总大小超过限制（{max_total_size} 字节）"
                            )
                        output.write(chunk)
    except BadZipFile as exc:
        raise ArchiveValidationError("文件不是有效的 ZIP 压缩包") from exc
    except Exception:
        if destination.exists():
            shutil.rmtree(destination)
        raise
