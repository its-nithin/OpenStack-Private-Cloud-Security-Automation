"""Small JSON records that survive a crash: written whole or not at all, readable only by us."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_ID = re.compile(r"[0-9a-f]{12}")


class Records:
    def __init__(self, folder: Path):
        self._folder = folder
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Hold off everyone else using this folder, in this process or another."""
        with open(self._folder / ".lock", "w") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            yield

    def save(self, record_id: str, record: dict[str, Any]) -> None:
        path = self._folder / f"{record_id}.json"
        temporary = path.with_suffix(f".{os.getpid()}.tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w") as file:
            json.dump(record, file, indent=2)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        folder = os.open(self._folder, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def load(self, record_id: str) -> dict[str, Any] | None:
        path = self._folder / f"{record_id}.json"
        if not _ID.fullmatch(record_id) or not path.exists():
            return None
        return json.loads(path.read_text())

    def all(self) -> list[dict[str, Any]]:
        records = [json.loads(p.read_text()) for p in self._folder.glob("*.json")]
        return sorted(records, key=lambda r: r["created_at"])
