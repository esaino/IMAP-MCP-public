"""Append-only JSON-lines audit log. Written to disk only; never returned to the model."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

_REDACT_KEYS = {"password", "secret", "token"}


class AuditLog:
    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._lock = threading.Lock()
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    @property
    def path(self) -> Path | None:
        return self._path

    def record(self, event: str, **fields: Any) -> None:
        if self._path is None:
            return
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event}
        for k, v in fields.items():
            entry[k] = "[redacted]" if k.lower() in _REDACT_KEYS else v
        line = json.dumps(entry, default=str, ensure_ascii=False)
        with self._lock:
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (line + "\n").encode("utf-8"))
            finally:
                os.close(fd)
