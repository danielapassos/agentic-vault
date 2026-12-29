"""Test-only RFC fixtures and isolated relying service. No real credentials."""

import json
import pickle
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from creator_access.authenticator import Challenge, LoginGrant, Result, Scope
from creator_access.authenticator_demo import LocalService, exercise
from creator_access.cli import main


@pytest.fixture
def setup():
    times = [90, 90]
    key = secrets.token_bytes(20)
    scope = Scope("https://auth.example", "account1", "session1", "run1")
    challenge = Challenge("check1", scope, "totp", 90, 210)
    service = LocalService(key, challenge, lambda: times[0])

    def grant(**kw):
        options = {
            "key": key,
            "scope": scope,
            "lifetime": 120,
            "authority": service,
            "clock": lambda: times[0],
            "monotonic": lambda: times[1],
        }
        options.update(kw)
        return LoginGrant(**options)

    return times, grant, service, challenge


def test_exercise():
    result = exercise()
    assert result["passed"] and result["submissions"] == 2


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        (59, b"287082"),
        (1111111109, b"081804"),
        (1111111111, b"050471"),
        (1234567890, b"005924"),
        (2000000000, b"279037"),
        (20000000000, b"353130"),
    ],
)
def test_rfc6238_appendix_b(timestamp, expected, setup):
    # Appendix B uses eight digits. The last six are the six-digit profile.
    # Use the start of each published interval so that the rollover guard
    # does not suppress test cases that fall in its last five seconds.
    times, grant, service, c = setup
    start = timestamp // 30 * 30
    times[:] = [start, start]
    service.pending = replace(c, issued_at=start, expires_at=start + 90)
    service.verify_current = lambda challenge, value: (
        challenge == service.pending and value == expected
    )
    g = grant(key=b"12345678901234567890")
    assert g.attempt(c.request_id) == Result.VERIFIED


def test_wrong_enrollment(setup):
    _, grant, service, c = setup
    # The service must explicitly reject a failed verification. This test
    # forces an invalid token instead of relying on a random mismatch.
    from cryptography.hazmat.primitives.twofactor import InvalidToken

    class UnrelatedVerifier:
        def verify(self, value, now):
            raise InvalidToken

    service.verifier = UnrelatedVerifier()
    g = grant(uses=2)
    assert g.attempt(c.request_id) == Result.DECLINED
    assert g.attempt(c.request_id) == Result.USED
    assert service.count == 1


@pytest.mark.parametrize("identifier", [None, "", "/", "x" * 129, "id\n", 123, {}])
def test_bad_request_ids(setup, identifier):
    _, grant, service, c = setup
    g = grant()
    assert g.attempt(identifier) == Result.REFUSED and service.count == 0
    assert g.attempt(c.request_id) == Result.VERIFIED


def test_failed_lookup_is_private(setup, capsys):
    _, grant, service, c = setup

    def unavailable(*args):
        raise RuntimeError("sensitive provider information")

    g = grant()
    service.current = unavailable
    assert g.attempt(c.request_id) == Result.UNAVAILABLE and service.count == 0
    out = capsys.readouterr()
    assert out.out == out.err == ""


def test_expiration_during_lookup(setup):
    times, grant, service, c = setup
    g = grant(lifetime=10)

    def slow_lookup(_):
        times[:] = [100, 100]
        return c

    service.current = slow_lookup
    assert g.attempt(c.request_id) == Result.EXPIRED
    assert service.count == 0


@pytest.mark.parametrize("where", ["origin", "account_id", "session_id", "task_id"])
def test_scope(setup, where):
    _times, grant, service, c = setup
    service.pending = replace(
        c,
        scope=replace(
            c.scope, **{where: "https://other.example" if where == "origin" else "different"}
        ),
    )
    assert grant().attempt(c.request_id) == Result.REFUSED
    assert service.count == 0


@pytest.mark.parametrize(
    "method",
    ["text", "sms", "backup_code", "verification_code", "email", "unknown", "recovery", ""],
)
def test_method(setup, method):
    _times, grant, service, c = setup
    service.pending = replace(c, method=method)
    assert grant().attempt(c.request_id) == Result.REFUSED
    assert service.count == 0


@pytest.mark.parametrize(
    "origin",
    [
        "http://auth.example",
        "https://auth.example/",
        "https://auth.example?foo",
        "https://user@auth.example",
        "https://auth.example:443",
        "https://auth.example.",
        "https://auth.example/a",
        "https://-auth.example",
        "",
    ],
)
def test_origin(origin):
    with pytest.raises(ValueError):
        Scope(origin, "acc", "session", "task")


def test_revoke_and_serialization(setup):
    _, grant, service, c = setup
    g = grant()
    with pytest.raises(TypeError):
        pickle.dumps(g)
    g.revoke()
    assert g.attempt(c.request_id) == Result.USED
    assert service.count == 0 and c.request_id not in repr(c)


@pytest.mark.parametrize("first,second", [(211, 211), (100, 50), (60, 100), (102, 117)])
def test_clock(setup, first, second):
    times, grant, service, c = setup
    g = grant()
    times[:] = [first, second]
    assert g.attempt(c.request_id) == Result.EXPIRED and service.count == 0


def test_change_before_delivery(setup):
    _, grant, service, c = setup
    service.current = lambda _: next(results)
    results = iter([c, None])
    assert grant().attempt(c.request_id) == Result.REFUSED and service.count == 0


def test_stale_challenges(setup):
    _, grant, service, c = setup
    g = grant()
    for pending in [
        replace(c, issued_at=89),
        replace(c, expires_at=90),
        replace(c, expires_at=400),
        replace(c, issued_at=91),
    ]:
        service.pending = pending
        assert g.attempt(c.request_id) == Result.REFUSED
    assert service.count == 0


def test_no_delivery_on_expiry(setup):
    _, grant, service, c = setup
    service.pending = replace(c, expires_at=92)
    assert grant().attempt(c.request_id) == Result.EXPIRED
    assert service.count == 0


def test_multiple_requests(setup):
    times, grant, service, c = setup
    g = grant(uses=2)
    assert g.attempt(c.request_id) == Result.VERIFIED
    service.pending = replace(c, request_id="second")
    assert g.attempt("second") == Result.WAIT
    times[:] = [120, 120]
    assert g.attempt("second") == Result.VERIFIED
    times[:] = [150, 150]
    service.pending = replace(c, request_id="third")
    assert g.attempt("third") == Result.USED and service.count == 2


def test_concurrent(setup):
    _times, grant, service, c = setup
    g = grant(uses=2)
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(g.attempt, [c.request_id] * 12))
    assert results.count(Result.VERIFIED) == 1
    assert results.count(Result.USED) == 11 and service.count == 1


@pytest.mark.parametrize(
    ("response", "expect"),
    [(False, Result.DECLINED), (None, Result.UNKNOWN), ("true", Result.UNKNOWN)],
)
def test_failed_delivery(setup, response, expect):
    _, grant, service, c = setup
    g = grant(uses=2)
    service.verify_current = lambda *_: response
    assert g.attempt(c.request_id) == expect
    assert g.attempt("unrelated") == Result.USED


def test_lost_response(setup, capsys):
    _, grant, service, c = setup
    g = grant(uses=2)

    def error(*args):
        raise TimeoutError("sensitive text")

    service.verify_current = error
    assert g.attempt(c.request_id) == Result.UNKNOWN
    assert g.attempt(c.request_id) == Result.USED
    out = capsys.readouterr()
    assert out.out == out.err == ""


def test_bad_parameters(setup):
    _, grant, _, _ = setup
    with pytest.raises(TypeError):
        grant(scope=None)
    for args in (
        {"key": b"short"},
        {"lifetime": 0},
        {"lifetime": 30000},
        {"uses": 0},
        {"uses": 100000},
    ):
        with pytest.raises(ValueError):
            grant(**args)


def test_request_removed_before_verification(setup):
    _, grant, service, c = setup
    g = grant()
    assert g.attempt("missing") == Result.REFUSED
    service.pending = None
    assert not service.verify_current(c, b"no credential")
    assert service.count == 0


def test_cli_text(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ca", "authenticator-demo"])
    assert main() == 0
    output = capsys.readouterr()
    assert "Passed · True" in output.out
    assert "Submissions · 2" in output.out
    assert not output.err and not any(c.isdigit() and c != "2" for c in output.out)


def test_cli(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        "creator_access.cli.client_from_env", lambda: pytest.fail("Provider accessed")
    )
    monkeypatch.setattr(
        "sys.argv",
        ["ca", "--state-dir", str(tmp_path / "no_state"), "authenticator-demo", "--json"],
    )
    assert main() == 0
    out = capsys.readouterr().out
    assert json.loads(out)["passed"] and not any(c.isdigit() and c != "2" for c in out)
    assert not (tmp_path / "no_state").exists()
    monkeypatch.setattr("sys.argv", ["ca", "--live", "authenticator-demo"])
    assert main() == 1
