"""Combines findings into incidents. Adding a scenario means adding a line to SCENARIOS."""

from __future__ import annotations

from typing import NamedTuple

from secauto.models import Evidence, Finding, Incident

HOST, NETWORK, CONFIG = Evidence.HOST, Evidence.NETWORK, Evidence.CONFIG


class Scenario(NamedTuple):
    name: str
    needs: tuple[tuple[Evidence, str], ...]


SCENARIOS = (
    Scenario(
        "ssh_bruteforce",
        (
            (HOST, "ssh_login_after_failures"),
            (NETWORK, "ssh_connection_burst"),
            (CONFIG, "ssh_open_to_world"),
        ),
    ),
    Scenario("cryptominer", ((HOST, "sustained_cpu"), (NETWORK, "mining_protocol"))),
    Scenario("lateral_movement", ((HOST, "internal_fanout"), (NETWORK, "internal_scan"))),
    Scenario("data_exfiltration", ((HOST, "data_staged"), (NETWORK, "large_outbound_transfer"))),
    Scenario("stolen_credential", ((HOST, "credential_file_read"), (CONFIG, "api_change_unknown_source"))),
    Scenario("exposed_admin", ((CONFIG, "admin_port_open_to_world"), (NETWORK, "admin_port_connection"))),
)


class Correlator:
    """Opens one incident per scenario and resource, and stays quiet until it is closed."""

    def __init__(self, window: float = 120):
        self._window = window
        self._findings: dict[tuple[str, str, str | None], Finding] = {}
        self._open: set[tuple[str, str]] = set()

    def add(self, finding: Finding) -> list[Incident]:
        self._findings[finding.resource, finding.kind, finding.key] = finding
        incidents = []
        for scenario in SCENARIOS:
            if (finding.evidence, finding.kind) not in scenario.needs:
                continue
            if (scenario.name, finding.resource) in self._open:
                continue
            if incident := self._match(scenario, finding):
                self._open.add((scenario.name, finding.resource))
                incidents.append(incident)
        return incidents

    def close(self, scenario: str, resource: str) -> None:
        """Allow a new incident, using only evidence that arrives from now on."""
        self._open.discard((scenario, resource))
        for key in [k for k in self._findings if k[0] == resource]:
            del self._findings[key]

    def _match(self, scenario: Scenario, latest: Finding) -> Incident | None:
        recent = [
            f
            for f in self._findings.values()
            if f.resource == latest.resource and f.at >= latest.at - self._window
        ]
        for key in self._keys(scenario, recent, latest):
            chosen = []
            for evidence, kind in scenario.needs:
                match = next(
                    (f for f in recent if (f.evidence, f.kind) == (evidence, kind) and f.key in (key, None)),
                    None,
                )
                if match is None:
                    break
                chosen.append(match)
            else:
                return Incident(
                    scenario=scenario.name,
                    resource=latest.resource,
                    key=key,
                    at=latest.at,
                    findings=tuple(chosen),
                )
        return None

    @staticmethod
    def _keys(scenario: Scenario, recent: list[Finding], latest: Finding) -> list[str | None]:
        if latest.key is not None:
            return [latest.key]
        kinds = {kind for _, kind in scenario.needs}
        return sorted({f.key for f in recent if f.kind in kinds and f.key is not None}) or [None]
