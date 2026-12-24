import pytest

from secauto.approvals import ApprovalError, Approvals


@pytest.fixture
def clock():
    class Clock:
        now = 1000.0

        def __call__(self):
            return self.now

    return Clock()


@pytest.fixture
def approvals(tmp_path, clock):
    return Approvals(tmp_path / "approvals", ttl=60, clock=clock)


def test_nothing_is_approved_until_someone_approves(approvals):
    request = approvals.request("digest-1", "quarantine_vm victim")
    assert approvals.state(request) == "pending"
    with pytest.raises(ApprovalError, match="pending"):
        approvals.consume(request, "digest-1")
    approvals.approve(request, "alice")
    assert approvals.state(request) == "approved"
    assert approvals.consume(request, "digest-1") == "alice"


def test_an_approval_only_covers_the_exact_plan(approvals):
    request = approvals.request("digest-1", "x")
    approvals.approve(request, "alice")
    with pytest.raises(ApprovalError, match="changed"):
        approvals.consume(request, "digest-2")


def test_an_approval_works_once(approvals):
    request = approvals.request("d", "x")
    approvals.approve(request, "alice")
    approvals.consume(request, "d")
    with pytest.raises(ApprovalError, match="used"):
        approvals.consume(request, "d")


def test_an_approval_expires_before_and_after_it_is_given(approvals, clock):
    late = approvals.request("d", "x")
    clock.now += 61
    with pytest.raises(ApprovalError, match="expired"):
        approvals.approve(late, "alice")
    unused = approvals.request("d", "x")
    approvals.approve(unused, "alice")
    clock.now += 61
    with pytest.raises(ApprovalError, match="expired"):
        approvals.consume(unused, "d")


def test_a_refused_request_stays_refused(approvals):
    request = approvals.request("d", "x")
    approvals.deny(request, "alice")
    with pytest.raises(ApprovalError, match="denied"):
        approvals.approve(request, "bob")


def test_pending_lists_only_open_requests(approvals, clock):
    first = approvals.request("d", "one")
    clock.now += 61
    second = approvals.request("d", "two")
    assert [r["id"] for r in approvals.pending()] == [second]
    assert first != second


@pytest.mark.parametrize("bad", ["../../etc/passwd", "nope", ""])
def test_unknown_or_crafted_ids_are_rejected(approvals, bad):
    with pytest.raises(ApprovalError, match="no such request"):
        approvals.approve(bad, "alice")
