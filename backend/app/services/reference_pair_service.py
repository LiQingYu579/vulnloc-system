import hashlib

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import ReferencePatchPair
from app.schemas import ReferencePatchPairCreate


def normalize_reference_code(code: str) -> str:
    return code.replace("\r\n", "\n").replace("\r", "\n").rstrip()


def reference_hashes(language: str, vulnerable_code: str, patched_code: str) -> tuple[str, str, str, str, str]:
    vulnerable = normalize_reference_code(vulnerable_code)
    patched = normalize_reference_code(patched_code)
    if not vulnerable or not patched:
        raise ValueError("漏洞函数和修复函数代码均不能为空")
    if len(vulnerable) > settings.max_reference_code_chars or len(patched) > settings.max_reference_code_chars:
        raise ValueError(f"单个函数代码不能超过 {settings.max_reference_code_chars} 个字符")
    if vulnerable == patched:
        raise ValueError("漏洞函数和修复函数代码不能完全相同")
    vulnerable_hash = hashlib.sha256(vulnerable.encode("utf-8")).hexdigest()
    patched_hash = hashlib.sha256(patched.encode("utf-8")).hexdigest()
    pair_hash = hashlib.sha256(f"{language}\n{vulnerable}\n{patched}".encode("utf-8")).hexdigest()
    return vulnerable, patched, vulnerable_hash, patched_hash, pair_hash


def create_reference_pair(db: Session, data: ReferencePatchPairCreate) -> ReferencePatchPair:
    vulnerable, patched, vulnerable_hash, patched_hash, pair_hash = reference_hashes(
        data.language, data.vulnerable_code, data.patched_code
    )
    if db.scalar(select(ReferencePatchPair.id).where(ReferencePatchPair.pair_sha256 == pair_hash)):
        raise ValueError("相同补丁函数对已存在")
    pair = ReferencePatchPair(
        **data.model_dump(exclude={"vulnerable_code", "patched_code"}),
        vulnerable_code=vulnerable, patched_code=patched,
        vulnerable_code_sha256=vulnerable_hash, patched_code_sha256=patched_hash, pair_sha256=pair_hash,
    )
    db.add(pair)
    try: db.commit()
    except IntegrityError as exc: db.rollback(); raise ValueError("相同补丁函数对已存在") from exc
    db.refresh(pair)
    return pair
