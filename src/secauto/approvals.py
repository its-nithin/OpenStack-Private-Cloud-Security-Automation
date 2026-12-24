"""Approval requests. Each covers one exact plan, expires, and can be used once."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from secauto.models import new_id
from secauto.storage import Records


class ApprovalError(Exception):
    pass


class Approvals:
    def __init__(self, folder: Path, ttl: float, clock: Callable[[], float] = time.time):
        self._records = Records(folder)
        self._ttl = ttl
        self._clock = clock

    def request(self, digest: str, summary: str) -> str:
        now = self._clock()
        request_id = new_id()
        self._records.save(
            request_id,
            {
                "id": request_id,
                "digest": digest,
                "summary": summary,
                "state": "pending",
                "created_at": now,
                "expires_at": now + self._ttl,
            },
        )
        return request_id

    def approve(self, request_id: str, by: str) -> None:
        self._decide(request_id, "approved", by)

    def deny(self, request_id: str, by: str) -> None:
        self._decide(request_id, "denied", by)

    def state(self, request_id: str) -> str:
        return self._load(request_id)["state"]

    def pending(self) -> list[dict[str, Any]]:
        return [r for r in map(self._expire, self._records.all()) if r["state"] == "pending"]

    def consume(self, request_id: str, digest: str) -> str:
        """Use an approval for the plan with this digest, and return who gave it."""
        record = self._load(request_id)
        if record["state"] != "approved":
            raise ApprovalError(f"request {request_id} is {record['state']}")
        if record["digest"] != digest:
            raise ApprovalError("the plan changed after it was approved")
        self._records.save(request_id, record | {"state": "used"})
        return record["by"]

    def _decide(self, request_id: str, state: str, by: str) -> None:
        record = self._load(request_id)
        if record["state"] != "pending":
            raise ApprovalError(f"request {request_id} is {record['state']}")
        self._records.save(request_id, record | {"state": state, "by": by, "decided_at": self._clock()})

    def _load(self, request_id: str) -> dict[str, Any]:
        record = self._records.load(request_id)
        if record is None:
            raise ApprovalError("no such request")
        return self._expire(record)

    def _expire(self, record: dict[str, Any]) -> dict[str, Any]:
        if record["state"] in ("pending", "approved") and self._clock() > record["expires_at"]:
            return record | {"state": "expired"}
        return record
