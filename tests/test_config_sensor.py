from pathlib import Path

from secauto.models import ApiChange
from secauto.sensors.config import parse_audit

LINES = (Path(__file__).parent / "fixtures" / "neutron_audit.log").read_text().splitlines()


def test_only_the_final_event_of_a_request_counts():
    request, response = LINES
    assert parse_audit(request, at=9.0) is None
    assert parse_audit(response, at=9.0) == ApiChange(
        at=9.0,
        user_id="d936f54b647d4b569d3bdbb21d4f178e",
        user_name="webapp-svc",
        address="10.30.0.66",
        path="/v2.0/security-groups",
        success=True,
    )


def test_failed_changes_are_marked():
    assert parse_audit(LINES[1].replace('"outcome": "success"', '"outcome": "failure"'), 0).success is False


def test_other_lines_are_ignored():
    for line in (
        "",
        "INFO neutron something",
        LINES[1][:300],
        LINES[1].replace("notification.audit.http.response", "other"),
    ):
        assert parse_audit(line, 0) is None
