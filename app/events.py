"""Thread-safe Server-Sent Events (SSE) broadcaster for real-time ReAct telemetry."""

from __future__ import annotations

import collections
import json
import queue
import threading
import time
from typing import Any, Generator, Optional

from enrichment import strip_secrets


class EventBroadcaster:
    """Publishes sanitized ReAct investigation steps to live SSE subscribers with bounded replay."""

    def __init__(self, history_size: int = 200, max_subscriber_queue: int = 100) -> None:
        self._lock = threading.Lock()
        self._history: collections.deque[dict[str, Any]] = collections.deque(maxlen=history_size)
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._max_q = max_subscriber_queue
        self._seq = 0

    def publish(
        self,
        phase: str,
        message: str,
        correlation_id: str = "",
        extra: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        safe_msg = strip_secrets(str(message or ""))[:500]
        with self._lock:
            self._seq += 1
            evt: dict[str, Any] = {
                "seq": self._seq,
                "ts": round(time.time(), 3),
                "correlation_id": str(correlation_id or ""),
                "phase": str(phase or "INFO").upper(),
                "message": safe_msg,
            }
            if extra:
                evt["extra"] = extra
            self._history.append(evt)
            dead: list[queue.Queue[dict[str, Any]]] = []
            for sub_q in self._subscribers:
                try:
                    sub_q.put_nowait(evt)
                except queue.Full:
                    dead.append(sub_q)
            for dq in dead:
                self._subscribers.discard(dq)
        return evt

    def recent(self, limit: int = 50, correlation_id: str = "") -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._history)
        if correlation_id:
            items = [e for e in items if e.get("correlation_id") == correlation_id]
        return items[-max(1, limit) :]

    def stream(
        self,
        correlation_id: str = "",
        heartbeat_s: float = 15.0,
        max_events: Optional[int] = None,
    ) -> Generator[str, None, None]:
        sub_q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=self._max_q)
        with self._lock:
            self._subscribers.add(sub_q)
        delivered = 0
        try:
            while True:
                if max_events is not None and delivered >= max_events:
                    if max_events == 0:
                        yield ": heartbeat\n\n"
                    break
                try:
                    evt = sub_q.get(timeout=heartbeat_s)
                except queue.Empty:
                    yield ": heartbeat\n\n"
                    if max_events == 0:
                        break
                    continue
                if correlation_id and evt.get("correlation_id") != correlation_id:
                    continue
                payload = json.dumps(evt, ensure_ascii=False, separators=(",", ":"))
                yield f"event: agent_step\ndata: {payload}\n\n"
                delivered += 1
        finally:
            with self._lock:
                self._subscribers.discard(sub_q)


broadcaster = EventBroadcaster()
