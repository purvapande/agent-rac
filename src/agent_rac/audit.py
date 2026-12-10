"""Optional audit-log hook for permission graph mutations."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from enum import StrEnum
from typing import Any


class AuditEventType(StrEnum):
    """Audit event types emitted by agent_rac."""

    PERMISSION_TRIPLE_WRITTEN = "permission_triple_written"
    BOUNDARY_VIOLATION = "boundary_violation"


AuditWriter = Callable[..., Awaitable[None]]


async def write_audit_event(
    session: Any,
    event_type: AuditEventType,
    agent_id: str | None = None,
    run_id: str | None = None,
    attempt_id: str | None = None,
    payload: dict[str, Any] | None = None,
    *,
    extraction_id: uuid.UUID | str | None = None,
    audit_model: type[Any] | None = None,
) -> None:
    """Insert one audit row using *audit_model*; caller commits.

    No-op when *audit_model* or *session* is ``None``.
    """
    if audit_model is None or session is None:
        return
    run_uuid = uuid.UUID(run_id) if run_id else None
    attempt_uuid = uuid.UUID(attempt_id) if attempt_id else None
    extraction_uuid: uuid.UUID | None = None
    if extraction_id:
        try:
            extraction_uuid = uuid.UUID(str(extraction_id))
        except ValueError:
            extraction_uuid = None
    pl: dict[str, Any] = dict(payload) if payload is not None else {}
    row = audit_model(
        event_type=event_type.value,
        agent_id=agent_id,
        run_id=run_uuid,
        attempt_id=attempt_uuid,
        extraction_id=extraction_uuid,
        payload=pl,
    )
    session.add(row)
