import logging
from collections.abc import Mapping
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditEvent
from app.observability import request_id_context

logger = logging.getLogger(__name__)
_SENSITIVE = {"code", "content", "source", "password", "database_url", "traceback", "vulnerable_code", "patched_code"}


def _safe_context(context: Mapping[str, Any] | None) -> dict | None:
    if not context:
        return None
    result: dict[str, Any] = {}
    for key, value in context.items():
        if key.lower() in _SENSITIVE:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            result[key] = value[:500] if isinstance(value, str) else value
        elif isinstance(value, (list, tuple)):
            result[key] = [item for item in value[:20] if isinstance(item, (str, int, float, bool))]
    return result or None


def record_event(
    db: Session, event_type: str, action: str, status: str, summary: str, *,
    project_id: int | None = None, entity_type: str | None = None,
    entity_id: int | None = None, context: Mapping[str, Any] | None = None,
    request_id: str | None = None,
) -> AuditEvent | None:
    event = AuditEvent(
        project_id=project_id, event_type=event_type[:64], action=action[:128], status=status[:32],
        summary=summary[:500], entity_type=entity_type[:64] if entity_type else None,
        entity_id=entity_id, context_json=_safe_context(context),
        request_id=(request_id or request_id_context.get())[:128],
    )
    try:
        db.add(event)
        db.commit()
        db.refresh(event)
        return event
    except Exception:
        db.rollback()
        logger.exception("audit event persistence failed", extra={"event_type": event_type, "action": action})
        return None
