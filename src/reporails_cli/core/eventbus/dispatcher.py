"""Turn one raw hook payload into records in the session log. Never raises."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from reporails_cli.core.eventbus import store
from reporails_cli.core.eventbus.adapters.claude import ClaudeAdapter
from reporails_cli.core.eventbus.port import SUBSCRIBERS, PayloadRefused, get_adapter, register
from reporails_cli.core.platform.contract.json_value import JsonObject, as_object, as_str
from reporails_cli.core.platform.dto.events import EventRecord

logger = logging.getLogger(__name__)

register(ClaudeAdapter())


def record_payload(
    log_folder: Path,
    agent: str,
    raw: bytes | str,
    *,
    now: Callable[[], datetime],
    cleanup_days: Callable[[Path | None], int | None],
) -> None:
    """Append the records the agent's adapter resolves from `raw`, or one `refusal` record, to the session logs in
    `log_folder`, each stamped with the time `now` returns. `cleanup_days` answers the settings' retention for a
    project folder when a session start prunes the folder. Never raises."""
    try:
        _record(log_folder, agent, raw, now, cleanup_days)
    except Exception:  # pylint: disable=broad-exception-caught  # the hook must never fail the agent
        logger.debug("event bus could not record a payload", exc_info=True)


def _deliver(log_folder: Path, record: EventRecord) -> None:
    try:
        store.append(log_folder, record)
    except Exception:  # pylint: disable=broad-exception-caught  # a failed append must not stop the subscribers
        logger.debug("event log could not append a record", exc_info=True)
    for subscriber in SUBSCRIBERS:
        try:
            subscriber(record)
        except Exception:  # pylint: disable=broad-exception-caught  # one subscriber must not stop the others
            logger.debug("event subscriber failed", exc_info=True)


def _record(
    log_folder: Path,
    agent: str,
    raw: bytes | str,
    now: Callable[[], datetime],
    cleanup_days: Callable[[Path | None], int | None],
) -> None:
    payload: JsonObject = {}
    moment = now()
    stamp = moment.isoformat()
    try:
        payload = as_object(json.loads(raw))
        adapter = get_adapter(agent)
        if adapter is None:
            raise PayloadRefused(f"unknown agent: {agent}")
        records = adapter.resolve(payload, stamp)
    except (ValueError, PayloadRefused) as err:
        reason = err.reason if isinstance(err, PayloadRefused) else f"payload is not JSON: {err}"
        records = [
            EventRecord(
                agent=agent,
                event="refusal",
                session_id=as_str(payload.get("session_id")) or "unknown",
                time=stamp,
                refusal=reason,
            )
        ]
    for record in records:
        _deliver(log_folder, record)
        if record.event == "session_start":
            store.prune(
                log_folder,
                None if record.cwd is None else Path(record.cwd),
                now=moment.timestamp(),
                cleanup_days=cleanup_days,
            )
