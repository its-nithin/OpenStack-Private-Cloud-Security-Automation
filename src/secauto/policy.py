"""Asks OPA what to do. If OPA gives anything but a well-formed answer, nothing is allowed.

OPA runs once per decision instead of as a server: WSL distros share one network, so a local
policy server without authentication would be open to all of them.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, ValidationError

from secauto.models import Decision, Incident


class _Strict(Decision):
    model_config = ConfigDict(strict=True, extra="forbid")


class PolicyEngine:
    def __init__(self, policies: Path, context: dict[str, Any], opa: str = "opa", timeout: float = 5):
        self._policies = policies
        self._context = context
        self._opa = opa
        self._timeout = timeout

    def decide(self, incident: Incident, target: dict[str, Any]) -> Decision:
        request = {
            "incident": {
                "id": incident.id,
                "scenario": incident.scenario,
                "resource": incident.resource,
                "evidence": sorted({f.evidence.value for f in incident.findings}),
            },
            "target": target,
            "context": self._context,
        }
        command = [
            self._opa,
            "eval",
            "--format",
            "json",
            "--data",
            str(self._policies),
            "--stdin-input",
            "data.secauto.response.decision",
        ]
        try:
            done = subprocess.run(
                command,
                input=json.dumps(request),
                capture_output=True,
                text=True,
                timeout=self._timeout,
                check=True,
            )
            value = json.loads(done.stdout)["result"][0]["expressions"][0]["value"]
            return Decision(**_Strict.model_validate_json(json.dumps(value)).model_dump())
        except (
            OSError,
            subprocess.SubprocessError,
            ValueError,
            LookupError,
            TypeError,
            ValidationError,
        ) as error:
            return Decision(allow=False, reasons=(f"policy engine failed: {type(error).__name__}",))
