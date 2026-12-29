"""No account access. Fixtures use the real SDK and local-only transports."""

import base64
import json
import os
import secrets
import socket
import time
from types import SimpleNamespace

import httpx
import pytest
from joserfc import jwe
from joserfc.jwk import RSAKey

from creator_access.autofill import PROTECTED
from creator_access.relay import SITE_URL, Recipient, Relay, digest, read_credential
from creator_access.standby import Host, control, credentials, listen, options, run
from creator_access.state import State, Stop
from tests.test_autofill import NAME, PASSWORD, PW, SECRET, USER, form
from tests.test_hosted import ORIGIN, SID, SITE

pytest_plugins = ("tests.test_hosted",)


def create(*, origin=ORIGIN, task="creator", allow=True):
    return Recipient.new(SITE, origin, task, SID, "environment_1", None, allow)


def claim(slot, code=False, overrides=None):
    descriptor = json.loads(slot.pair.raw)
    run_id = secrets.token_hex(16)
    expires = int((time.time() + 900) * 1000)
    data = {
        "format": "creator-standby-fill/v1",
        "binding": digest(slot.pair.raw),
        "run": run_id,
        "origin": slot.pair.origin,
        "username": NAME,
        "password": PW,
        "seed": base64.b32encode(SECRET).decode() if code else "",
        "expires": expires,
    }
    data.update(overrides or {})
    key = RSAKey.import_key(base64.b64decode(descriptor["public_key"]))
    sealed = jwe.encrypt_compact(
        json.loads(PROTECTED),
        json.dumps(data).encode(),
        key,
        algorithms=["RSA-OAEP-256", "A256GCM"],
    )
    return {
        "state": "claimed",
        "run": run_id,
        "lease": secrets.token_hex(16),
        "expires": expires,
        "code": code,
        "ticket": sealed,
    }


def test_pair_and_ephemeral_key():
    slot = create()
    d = json.loads(slot.pair.raw)
    assert d["challenge"] == digest(slot.proof.encode()) and slot.proof not in str(d)
    assert len(slot.host) == 24 and slot.host == digest(slot.pair.raw)[:24]
    delivery = claim(slot, True)
    grant = slot.accept(delivery)
    assert grant.setup == SECRET and grant.username == NAME and grant.password == PW
    assert 0 < grant.lifetime <= 285
    assert all(x not in repr(grant) + repr(slot) for x in (NAME, PW, SECRET.decode(), slot.proof))
    assert slot.pair.key is None
    with pytest.raises(Stop):
        slot.accept(delivery)
    grant.close()
    slot.close()
    assert not slot.proof and not grant.setup and not grant.password


@pytest.mark.parametrize(
    "overrides",
    [
        {"origin": "https://tiktok.com"},
        {"binding": "a" * 64},
        {"run": "a" * 32},
        {"expires": 1},
        {"format": "creator-fill/v1"},
        {"extra": True},
        {"username": ""},
        {"password": "bad\nlabel"},
        {"seed": "1234"},
        {"seed": base64.b32encode(SECRET).decode()},
    ],
)
def test_mismatch_consumes_key(overrides):
    slot = create()
    delivery = claim(slot, overrides=overrides)
    with pytest.raises(Stop) as exc:
        slot.accept(delivery)
    assert slot.pair.key is None
    assert all(x not in str(exc.value) for x in (PW, NAME, slot.proof))


def test_host_opt_in_and_lifetime():
    slot = create(allow=False)
    with pytest.raises(Stop):
        slot.accept(claim(slot, True))
    slot = create()
    slot.pair.started -= 1800
    with pytest.raises(Stop):
        slot.accept(claim(slot))
    for fields in [
        {"origin": "https://studio.example"},
        {"task": "threads_reader"},
        {"task": "signins"},
    ]:
        with pytest.raises(Stop):
            create(**fields)


class FakeSite:
    def __init__(self):
        self.calls = []
        self.response = {"state": "waiting"}
        self.revoke_at = None
        self.drop_at = None
        self.outcome = None

    def post(self, data):
        op = data["op"]
        self.calls.append(op)
        if op == self.drop_at:
            raise TimeoutError(PW)
        if op == "register":
            return {"state": "waiting"}
        if op == "poll":
            return self.response
        if op == "guard":
            return {"authorized": self.calls.count("guard") != self.revoke_at}
        if op == "finish":
            self.outcome = data["result"]
            return {"finished": True}
        assert op == "close"
        return {"closed": True}


def prepare(pair):
    b, tr = pair
    b.new(SITE, 25)
    relay = FakeSite()
    host = Host(b, relay, SITE, ORIGIN, "creator")
    assert len(control(host, b"pair")) == 24
    assert host.tick() == "waiting"
    relay.response = {"state": "armed"}
    assert host.tick() == "armed"
    relay.response = claim(host.slot)
    return host, b, tr, relay


@pytest.mark.parametrize("step", [1, 2, 3])
def test_confirmation_required_before_turn_and_before_fill(pair, step):
    host, b, tr, relay = prepare(pair)
    relay.revoke_at = step

    def step_request(_):
        tr.require(form(USER, PASSWORD))

    # In this fixture a denied third guard occurs just before the first form.
    assert host.tick(wait=step_request) == "review"
    assert len(tr.posts) == (2 if step == 3 else 1)
    assert not b.state.outstanding(SITE)
    assert host.slot is None


def test_session_read_recovers_without_a_second_turn(pair):
    host, b, tr, relay = prepare(pair)
    tr.errors = [503]
    assert host.tick(wait=lambda _: tr.complete("observed")) == "observed"
    assert len(tr.posts) == 2 and len(tr.errors) == 0
    assert not b.state.outstanding(SITE)
    assert relay.outcome == "observed"
    assert host.tick() == "observed" and relay.calls.count("finish") == 1


@pytest.mark.parametrize(
    "case", ["busy", "held", "uncertain", "different", "missing", "old_turn", "budget", "origin"]
)
def test_reject_changed_sessions_before_start(pair, case):
    host, b, tr, _ = prepare(pair)
    if case == "busy":
        b.state.update(SITE, pending="probe_held")
    if case == "held":
        b.state.record(SITE, "blocked")
    if case == "uncertain":
        b.state.reserve(SITE, "old")
    if case == "different":
        tr.session["environment"]["id"] = "other"
    if case == "missing":
        tr.errors = [404]
    if case == "old_turn":
        tr.turns = [{"id": "other", "session_id": SID, "status": "completed", "subagent_id": None}]
    if case == "budget":
        tr.session["status"] = "budget_reached"
    if case == "origin":
        tr.session.update(
            status="requires_action",
            required_actions=[
                {
                    "type": "computer_use_approval_request",
                    "request_id": "access",
                    "turn_id": "other",
                    "request": {"type": "browser_origin_access", "origin": ORIGIN},
                }
            ],
        )
    assert host.tick() in {
        "changed",
        "blocked",
        "uncertain",
        "recycled",
        "unreachable",
        "review",
        "budget",
        "approval",
    }
    assert len(tr.posts) == 1
    assert host.slot is None


def test_lost_delivery_or_ambiguous_submission_is_not_replayed(pair):
    host, b, tr, relay = prepare(pair)
    relay.drop_at = "poll"
    slot = host.slot
    assert host.tick() == "interrupted"
    assert len(tr.posts) == 1 and host.slot is None and not slot.proof and slot.pair.key is None
    assert host.tick() == "interrupted"
    relay.drop_at = None
    host.pair()
    relay.response = claim(host.slot)

    def fail_on_password(_):
        tr.require(form(USER, PASSWORD))
        tr.lose = True

    assert host.tick(wait=fail_on_password) == "uncertain"
    assert len(tr.posts) == 3 and b.state.outstanding(SITE) == 1
    with pytest.raises(Stop):
        host.pair()
    assert host.tick() == "uncertain" and len(tr.posts) == 3


def test_reconcile_old_turn_without_creating_a_replacement(pair):
    b, tr = pair
    b.new(SITE, 25)
    b.begin(SITE)
    tr.complete("blocked")
    host = Host(b, FakeSite(), SITE, ORIGIN, "creator")
    with pytest.raises(Stop):
        host.pair()
    assert host.state == "blocked" and b.state.hold(SITE)
    assert len(tr.posts) == 2


def test_public_example_refuses_real_relay_traffic():
    if SITE_URL.startswith("https://vault.example.invalid/"):
        with pytest.raises(Stop, match="example Site is offline"):
            Relay("synthetic")


def test_transport_uses_exact_origin_and_never_forwards_or_retries():
    seen = []

    def send(req):
        assert str(req.url) == SITE_URL
        assert req.headers["oai-sites-authorization"] == "Bearer synthetic"
        assert (
            "origin" not in req.headers
            and "cookie" not in req.headers
            and "authorization" not in req.headers
        )
        seen.append(1)
        if len(seen) == 1:
            return httpx.Response(
                200, json={"state": "waiting"}, headers={"Set-Cookie": "test=fixture"}
            )
        if len(seen) == 2:
            return httpx.Response(307, headers={"location": "https://example.invalid/"})
        if len(seen) == 3:
            raise httpx.ReadTimeout(PW)
        return httpx.Response(200, json={"data": "a" * 20000})

    relay = Relay("synthetic", transport=httpx.MockTransport(send))
    try:
        assert relay.post({"op": "poll"}) == {"state": "waiting"}
        for idx in range(2, 5):
            with pytest.raises(Stop) as exc:
                relay.post({"op": "poll"})
            assert len(seen) == idx and PW not in str(exc.value)
    finally:
        relay.close()


def test_credentials_and_offline_doctor(tmp_path, capsys):
    key = tmp_path / "openai-key"
    tk = tmp_path / "site-token"
    key.write_text("sk-" + secrets.token_hex(24))
    tk.write_text(secrets.token_hex(24))
    tk.chmod(0o600)
    key.chmod(0o644)
    with pytest.raises(Stop):
        read_credential(key)
    key.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(key)
    with pytest.raises(Stop):
        read_credential(link)
    assert credentials(tmp_path) == (key.read_text(), tk.read_text())
    args = options(["--state-dir", str(tmp_path), "doctor", SITE, "--credentials", str(tmp_path)])
    assert run(args) == 2
    state = State(tmp_path)
    state.bind(SITE, SID, "env")
    state.close()
    assert run(args) == 0
    log = capsys.readouterr().out
    assert key.read_text() not in log and tk.read_text() not in log and "Offline only" in log
    tk.write_text("v" * 32 + "\n" + PW)
    with pytest.raises(Stop):
        credentials(tmp_path)


def test_daemon_checks_local_socket_and_cost_switches(tmp_path):
    for cmd in ("serve", "provision"):
        with pytest.raises(SystemExit):
            options([cmd, SITE])
    with listen(tmp_path, SITE) as listener:
        assert listener.family == socket.AF_UNIX
        assert not os.lstat(tmp_path / (SITE + ".sock")).st_mode & 0o077
        with pytest.raises(Stop), listen(tmp_path, SITE):
            pytest.fail("second service")
    path = tmp_path / (SITE + ".sock")
    assert not path.exists()
    path.write_text("existing")
    with pytest.raises(Stop), listen(tmp_path, SITE):
        pytest.fail("socket hijack")
    assert path.read_text() == "existing"
    with pytest.raises(Stop):
        control(SimpleNamespace(), b"other")


def test_reconcile_reads_the_original_pending_turn_once_and_never_clear_holds(pair):
    b, tr = pair
    b.new(SITE, 25)
    b.begin(SITE)
    tr.complete()
    host = Host(b, FakeSite(), SITE, ORIGIN, "creator")
    assert control(host, b"reconcile") == "observed"
    assert b.state.session(SITE)["pending"] is None
    b.state.record(SITE, "blocked")
    assert control(host, b"reconcile") == "blocked"
    assert b.state.hold(SITE) and len(tr.posts) == 2


def test_service_local_control_over_private_socket(tmp_path, monkeypatch):
    """Exercise the real service loop and Unix protocol with a synthetic host."""
    from concurrent.futures import ThreadPoolExecutor

    from creator_access.standby import local_command, serve

    class FakeHost:
        state = "idle"
        slot = None

        def pair(self):
            self.slot = SimpleNamespace(host="abcd" * 6)
            self.state = "waiting"
            return self.slot.host

        def tick(self):
            self.state = "armed"

        def stop(self):
            self.slot = None
            self.state = "closed"

    class EndLoop(Exception):
        pass

    class Limited:
        def __init__(self, s):
            self.s = s
            self.calls = 0

        def settimeout(self, delay):
            self.s.settimeout(4 if delay is None else min(4, delay))

        def accept(self):
            if self.calls == 4:
                raise EndLoop()
            self.calls += 1
            return self.s.accept()

    host = FakeHost()
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    with listen(tmp_path, SITE) as sock, ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(serve, host, Limited(sock))
        assert local_command(tmp_path, SITE, "status") == "Host · idle"
        assert local_command(tmp_path, SITE, "pair").endswith("-".join(["abcd"] * 6))
        assert local_command(tmp_path, SITE, "status") == "Host · armed"
        assert local_command(tmp_path, SITE, "stop") == "Host · closed"
        with pytest.raises(EndLoop):
            task.result(timeout=4)
    assert host.slot is None


@pytest.fixture
def offline_relay(monkeypatch):
    """Keep even the CLI's internal Relay constructor on an inert transport."""
    original = Relay.__init__

    def offline(self, token, **kwargs):
        assert kwargs.get("transport") is None
        kwargs["transport"] = httpx.MockTransport(lambda _: pytest.fail("Unexpected HTTP"))
        original(self, token, **kwargs)

    monkeypatch.setattr(Relay, "__init__", offline)


def test_readiness_uses_only_the_site_and_prevents_cost_if_unreachable(
    monkeypatch, tmp_path, capsys, offline_relay
):
    token = secrets.token_hex(32)
    tk = tmp_path / "site-token"
    tk.write_text(token)
    tk.chmod(0o600)

    def site_check(self, data):
        assert self._token == token
        assert data == {"op": "ready"}
        return {"protocol": "creator-standby/v1", "store": "available", "runCreated": False}

    monkeypatch.setattr(Relay, "post", site_check)
    monkeypatch.setattr(
        "creator_access.standby.client_for_key", lambda _: pytest.fail("No API call allowed")
    )
    argv = ["--state-dir", str(tmp_path), "check-site", "--credentials", str(tmp_path), "--live"]
    assert run(options(argv)) == 0 and token not in capsys.readouterr().out
    key = tmp_path / "openai-key"
    key.write_text("sk-" + secrets.token_hex(24))
    key.chmod(0o600)
    monkeypatch.setattr(Relay, "post", lambda self, data: {"store": "unknown"})
    with pytest.raises(Stop):
        run(
            options(
                [
                    "--state-dir",
                    str(tmp_path),
                    "provision",
                    SITE,
                    "--credentials",
                    str(tmp_path),
                    "--live",
                    "--accept-costs",
                    "--limit-cents",
                    "25",
                ]
            )
        )


def test_system_network_only_when_explicitly_selected_for_site(monkeypatch, offline_relay):
    calls = []
    from creator_access.standby import check_site

    real = httpx.Client

    def fake(**kwargs):
        calls.append(dict(kwargs))
        return real(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(
                    200,
                    json={
                        "protocol": "creator-standby/v1",
                        "store": "available",
                        "runCreated": False,
                    },
                )
            ),
            trust_env=False,
        )

    monkeypatch.setattr("creator_access.relay.httpx.Client", fake)
    check_site("fixture")
    check_site("fixture", site_system_network=True)
    assert [item["trust_env"] for item in calls] == [False, True]
    assert all(not item["follow_redirects"] and item.get("verify", True) for item in calls)
    with pytest.raises(Stop):
        check_site("fixture", site_system_network="yes")
    assert not options(["check-site", "--live"]).site_system_network
    assert options(
        [
            "serve",
            "instagram",
            "--task",
            "creator",
            "--live",
            "--accept-costs",
            "--site-system-network",
        ]
    ).site_system_network
