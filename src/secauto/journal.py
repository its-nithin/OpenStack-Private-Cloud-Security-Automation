"""The original state of everything the platform changes, saved before the change."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from secauto.storage import Records


class Journal:
    def __init__(self, folder: Path):
        self._records = Records(folder)
        self.lock = self._records.lock

    def start(self, change_id: str, **record: Any) -> None:
        self._records.save(
            change_id, {"id": change_id, "status": "started", "created_at": time.time(), **record}
        )

    def update(self, change_id: str, **changes: Any) -> None:
        self._records.save(change_id, (self._records.load(change_id) or {}) | changes)

    def get(self, change_id: str) -> dict[str, Any] | None:
        return self._records.load(change_id)

    def all(self) -> list[dict[str, Any]]:
        return self._records.all()
