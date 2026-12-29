"""Synthetic host identification and pairing. No HTTP outside the offline fixture."""

import base64
import json
import os
import time
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from creator_access import standby
from creator_access.device import (
    INTERVAL,
    Device,
    emit,
    identity_file,
    link_loop,
    presence_state,
    probe,
)
from creator_access.relay import digest
from creator_access.state import Stop
from tests.test_hosted import ORIGIN, SITE
from tests.test_standby import FakeSite

pytest_plugins = ("tests.test_hosted",)


class TestExit(Exception):
    __test__ = False


def identity(site=SITE, task="creator"):
    return Device(ec.generate_private_key(ec.SECP256R1()), site, task)


def verify(data):
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(data["key"]))
    text = json.dumps(
        ["creator-link/v1", data["key"], data["task"], data["platform"]], separators=(",", ":")
    )
    assert digest(text.encode())[:32] == data["device"]
    text = json.dumps(
        ["creator-presence/v1", data["device"], data["stamp"], data["state"], data["slot"]],
        separators=(",", ":"),
    )
    sig = bytes.fromhex(data["signature"])
    der = utils.encode_dss_signature(
        int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    )
    key.verify(der, text.encode(), ec.ECDSA(hashes.SHA256()))


class Site(FakeSite):
    def __init__(self):
        super().__init__()
        self.pings = []
        self.ask = False
        self.closed = False

    def post(self, body):
        if body["op"] not in ("presence", "probe"):
            return super().post(body)
        verify(body)
        self.pings.append(body)
        if body["op"] == "probe":
            return {
                "protocol": "creator-link/v1",
                "signatureVerified": True,
                "store": "available",
                "runCreated": False,
                "linked": False,
            }
        asks, self.ask = self.ask, False
        return {"accepted": True, "prepare": asks}

    def close(self):
        self.closed = True


def test_identity_lifetime_and_public_only(tmp_path):
    with pytest.raises(Stop):
        identity_file(tmp_path, SITE, "creator")
    d = identity_file(tmp_path, SITE, "creator", create=True)
    same = identity_file(tmp_path, SITE, "creator", create=True)
    assert d.display == same.display and d.device == same.device
    assert d.device == d.display[4:].replace("-", "").lower()
    assert d.device != identity_file(tmp_path, "threads", "creator", create=True).device
    proof = d.presence("waiting", "f" * 24)
    assert 0 <= abs(proof["stamp"] - int(time.time() * 1000)) < 2000
    assert d.presence("offline")["stamp"] > proof["stamp"]
    verify(proof)
    assert set(proof) == {
        "op",
        "device",
        "key",
        "task",
        "platform",
        "state",
        "slot",
        "stamp",
        "signature",
    }
    path = tmp_path / (SITE + "-creator.device")
    assert path.stat().st_mode & 0o077 == 0
    assert path.read_text() not in repr(d) + str(proof)
    path.chmod(0o644)
    with pytest.raises(Stop):
        identity_file(tmp_path, SITE, "creator", create=True)


@pytest.mark.parametrize("bad", ["malformed", "wrong", "link", "hardlink"])
def test_identity_refuses_unsafe_storage(tmp_path, bad):
    path = tmp_path / (SITE + "-creator.device")
    raw = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path.write_bytes(base64.b64encode(raw) if bad == "wrong" else b"malformed")
    path.chmod(0o600)
    if bad == "link":
        path.rename(tmp_path / "target")
        path.symlink_to(tmp_path / "target")
    if bad == "hardlink":
        os.link(path, tmp_path / "second")
    before = path.read_bytes()
    with pytest.raises(Stop):
        identity_file(tmp_path, SITE, "creator", create=True)
    assert path.read_bytes() == before


def test_scope_and_assertion_vocabulary(tmp_path):
    for site, task in [
        ("instagram", "threads_reader"),
        ("../target", "creator"),
        ("instagram", "signins"),
    ]:
        with pytest.raises(Stop):
            identity(site, task)
        with pytest.raises(Stop):
            identity_file(tmp_path, site, task, create=True)
    for state, slot in [
        ("bad", None),
        ("waiting", None),
        ("idle", "a" * 24),
        ("waiting", "z" * 24),
        ("waiting", "a" * 23),
        ("waiting", False),
    ]:
        with pytest.raises(Stop):
            identity().presence(state, slot)


@pytest.mark.parametrize(
    "reply",
    [
        None,
        {"accepted": True},
        {"accepted": 1, "prepare": False},
        {"accepted": True, "prepare": 1},
        {"accepted": True, "prepare": True},
        {"accepted": True, "prepare": False, "ticket": "ignore"},
    ],
)
def test_relay_cannot_grant_itself_login(reply):
    relay = SimpleNamespace(post=lambda _: reply)
    with pytest.raises(Stop):
        emit(identity(), relay)
    with pytest.raises(Stop):
        probe(relay)


def test_signed_probe_stays_ephemeral_and_keyless(monkeypatch, tmp_path, capsys):
    (tmp_path / "site-token").write_text("test_" * 14)
    (tmp_path / "site-token").chmod(0o600)
    relay = Site()
    monkeypatch.setattr(standby, "Relay", lambda *a, **kw: relay)
    monkeypatch.setattr(standby, "credentials", lambda *_: pytest.fail("No API credential"))
    monkeypatch.setattr(standby, "client_for_key", lambda *_: pytest.fail("No project"))
    opts = standby.options(
        ["--state-dir", str(tmp_path), "check-link", "--credentials", str(tmp_path), "--live"]
    )
    assert standby.run(opts) == 0
    assert relay.closed and len(relay.pings) == 1 and relay.pings[0]["op"] == "probe"
    assert not relay.calls and list(tmp_path.iterdir()) == [tmp_path / "site-token"]
    out = capsys.readouterr().out
    assert "No registration" in out and "test_" not in out and relay.pings[0]["key"] not in out


def test_setup_service_emits_only_private_health(monkeypatch, tmp_path, capsys):
    relay = Site()
    monkeypatch.setattr(standby, "Relay", lambda *a, **kw: relay)
    monkeypatch.setattr(standby, "credentials", lambda *_: pytest.fail("No project"))
    monkeypatch.setattr(standby, "service_token", lambda *_: "synthetic")
    monkeypatch.setattr(standby, "client_for_key", lambda *_: pytest.fail("No browser"))

    def halt(secs):
        assert secs == INTERVAL
        raise TestExit

    monkeypatch.setattr(standby, "link_loop", lambda d, r: link_loop(d, r, wait=halt))
    args = ["--state-dir", str(tmp_path), "link-only", SITE, "--task", "creator", "--live"]
    with pytest.raises(TestExit):
        standby.run(standby.options(args))
    assert relay.closed
    assert [p["state"] for p in relay.pings] == ["link_only", "link_only", "offline"]
    assert not relay.calls and not capsys.readouterr().out
    args = ["--state-dir", str(tmp_path), "host-id", SITE, "--task", "creator"]
    with pytest.raises(Stop):
        standby.run(standby.options(args))
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    assert standby.run(standby.options(args)) == 0
    assert capsys.readouterr().out.strip() == identity_file(tmp_path, SITE, "creator").display
    with standby.service_lock(tmp_path, SITE), pytest.raises(Stop), standby.listen(tmp_path, SITE):
        pass


def test_link_prepares_only_public_key_and_preserves_offline_holds(pair):
    b, tr = pair
    relay, d = Site(), identity()
    host = standby.Host(b, relay, SITE, ORIGIN, "creator")
    emit(d, relay, host)
    assert relay.pings[-1]["state"] == "review" and not tr.posts
    b.new(SITE, 25)
    before = len(tr.posts)
    assert presence_state(host) == ("available", None)
    emit(d, relay, host)
    assert host.slot is None
    relay.ask = True
    emit(d, relay, host)
    try:
        assert relay.calls == ["register"] and relay.pings[-1]["state"] == "waiting"
        assert host.slot.host == relay.pings[-1]["slot"] and len(tr.posts) == before
        host.state = "armed"
        emit(d, relay, host)
        assert relay.pings[-1]["state"] == "busy" and not relay.pings[-1]["slot"]
    finally:
        host.stop()
    with pytest.raises(Stop):
        emit(identity("threads"), relay, host)
    b.state.record(SITE, "blocked")
    relay.ask = True
    with pytest.raises(Stop):
        emit(d, relay, host)
    assert b.state.hold(SITE) and host.slot is None and len(tr.posts) == before


def test_link_failure_does_not_retry_preparation(pair, monkeypatch):
    b, tr = pair
    b.new(SITE, 25)
    relay, d = Site(), identity()
    host = standby.Host(b, relay, SITE, ORIGIN, "creator")

    def reject():
        raise Stop("Declined")

    monkeypatch.setattr(host, "pair", reject)
    relay.ask = True
    emit(d, relay, host)
    assert relay.pings[-1]["state"] == "review" and host.state == "review"
    emit(d, relay, host)
    assert len(tr.posts) == 1 and not relay.calls


def test_idle_service_only_signs_presence(pair):
    b, tr = pair
    b.new(SITE, 25)
    relay, d = Site(), identity()
    host = standby.Host(b, relay, SITE, ORIGIN, "creator")

    class NoClient:
        def settimeout(self, secs):
            assert 0 < secs <= INTERVAL

        def accept(self):
            raise TestExit

    with pytest.raises(TestExit):
        standby.serve(host, NoClient(), d)
    assert [p["state"] for p in relay.pings] == ["available", "offline"]
    assert len(tr.posts) == 1 and not relay.calls
