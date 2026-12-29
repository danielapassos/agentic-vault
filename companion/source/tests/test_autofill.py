"""All fixtures use a fake HTTP transport, a synthetic vault and a temporary database."""

import base64
import hashlib
import json
import time
from pathlib import Path

import pytest
from joserfc import jwe
from joserfc.jwk import RSAKey

from creator_access.autofill import (
    DEMO_ORIGIN,
    PROTECTED,
    Grant,
    Pairing,
    action_for,
    drive,
    field_kind,
    fill_once,
    prepare_response,
    read_approval,
    run_approved,
)
from creator_access.cli import options, run
from creator_access.state import Stop
from tests.test_hosted import ORIGIN, SID, SITE, TURN, start

pytest_plugins = ("tests.test_hosted",)

SECRET = b"12345678901234567890"
NAME = "fictional@example.invalid"
PW = "fictional-password-for-local-tests"
USER = {"id": "username", "label": "Username", "type": "username", "required": True}
PASSWORD = {"id": "password", "label": "Password", "type": "password", "required": True}
TOTP = {
    "id": "authenticator_code",
    "label": "Authenticator code",
    "type": "verification_code",
    "required": True,
}


def form(*fields, origin=ORIGIN, options=None):
    return {
        "type": "browser_authentication",
        "credential_origin": origin,
        "fields": list(fields),
        "options": options or [],
    }


def authorization():
    return Grant(
        ORIGIN, SID, "environment_1", NAME, PW, SECRET, time.time(), time.monotonic(), 900
    )


def pending(pair, signin=True):
    b, tr = start(pair, signin)
    tr.require(form(USER, PASSWORD))
    assert b.check(SITE) == "login"
    return b, tr, authorization()


def ticket(p, **overrides):
    vals = {
        "format": "creator-fill/v1",
        "binding": hashlib.sha256(p.raw).hexdigest(),
        "origin": p.origin,
        "username": NAME,
        "password": PW,
        "seed": base64.b32encode(SECRET).decode(),
        "expires": p.deadline,
        "duration": 900,
    }
    vals.update(overrides)
    key = RSAKey.import_key(base64.b64decode(json.loads(p.raw)["public_key"]))
    return jwe.encrypt_compact(
        json.loads(PROTECTED),
        json.dumps(vals).encode(),
        key,
        algorithms=["RSA-OAEP-256", "A256GCM"],
    ).encode()


def test_pair_use_once():
    p = Pairing.start(DEMO_ORIGIN, "session", "env")
    assert len(p.fingerprint) == 12
    packet = ticket(p)
    g = p.accept(packet)
    assert g.username == NAME and g.password == PW and g.setup == SECRET
    assert p.key is None
    with pytest.raises(Stop):
        p.accept(packet)
    for sensitive in (NAME, PW, base64.b32encode(SECRET).decode()):
        assert sensitive not in repr(g) + repr(p) + repr(packet)
    g.close()
    assert g.closed and not any([g.username, g.password, g.setup])


@pytest.mark.parametrize(
    "changes",
    [
        {"origin": "https://elsewhere.invalid"},
        {"binding": "wrong"},
        {"duration": 999999},
        {"expires": 0},
        {"username": None},
        {"setup_key": "wrong"},
        {"seed": "123456"},
    ],
)
def test_pair_rejects_wrong_scope(changes):
    p = Pairing.start(ORIGIN, SID, "environment_1")
    with pytest.raises(Stop):
        p.accept(ticket(p, **changes))
    assert p.key is None


def test_pair_refuses_wrong_recipient_or_expired_request():
    p = Pairing.start(ORIGIN, SID, "environment_1")
    p2 = Pairing.start(ORIGIN, SID, "environment_1")
    packet = ticket(p)
    with pytest.raises(Stop):
        p2.accept(packet)
    p.started -= 901
    with pytest.raises(Stop):
        p.accept(packet)


def test_pair_file_limits(tmp_path):
    f = tmp_path / "grant.cvfill"
    f.write_bytes(b"x" * 17000)
    with pytest.raises(Stop):
        read_approval(f)
    f.write_bytes(b"packet")
    assert read_approval(f) == b"packet"
    s = tmp_path / "link.cvfill"
    s.symlink_to(f)
    with pytest.raises(Stop):
        read_approval(s)
    with pytest.raises(Stop):
        read_approval(Path("other.extension"))


@pytest.mark.parametrize(
    "field",
    [
        {"id": "otp", "label": "Code", "type": "verification_code", "required": True},
        {"id": "totp", "label": "SMS", "type": "verification_code", "required": True},
        {**USER, "required": False},
        {**USER, "id": "untrusted"},
        {**PASSWORD, "label": "New password"},
        {**PASSWORD, "id": "old_password"},
        {**USER, "type": "text"},
        None,
        {},
    ],
)
def test_unknown_inputs_stop(field):
    with pytest.raises(Stop):
        field_kind(field)


@pytest.mark.parametrize(
    "bad",
    [
        form(USER, PASSWORD, origin=None),
        form(PASSWORD),
        form(USER, PASSWORD, origin=ORIGIN + ".evil.invalid"),
        form(USER, USER),
        form(TOTP),
        form(USER, TOTP),
        form(USER, PASSWORD, options=[{"id": "identity_provider"}]),
        {"type": "browser_origin_access", "origin": ORIGIN},
        form(),
    ],
)
def test_unknown_form_never_submitted(bad):
    with pytest.raises(Stop):
        prepare_response(authorization(), bad)


def test_login_response_only_on_protected_channel_and_confirm_independently(pair):
    b, tr, g = pending(pair)
    assert fill_once(b, SITE, g) == "accepted"
    assert not g.username and not g.password
    evt = tr.posts[-1]["events"][0]
    assert evt["type"] == "agent.session.input.computer_use_approval_request_result"
    assert evt["request_id"] == "req_1"
    assert evt["response"]["fields"] == [
        {"field_id": "username", "value": NAME},
        {"field_id": "password", "value": PW},
    ]
    assert all(k not in json.dumps(tr.posts[:-1]) for k in [PW, NAME])
    assert b.inspect(SITE) == "running"
    tr.complete()
    assert b.check(SITE) == "observed"
    assert all(
        s not in "\n".join(b.state.db.iterdump())
        for s in [NAME, PW, base64.b32encode(SECRET).decode()]
    )


def test_explicit_code_only_after_account_and_password(pair, monkeypatch):
    b, tr, g = pending(pair)
    assert fill_once(b, SITE, g) == "accepted"
    tr.require(form(TOTP), "req_2")
    fixed = int(time.time() // 30) * 30 + 1
    monkeypatch.setattr(time, "time", lambda: fixed)
    g.start = fixed - (time.monotonic() - g.mono)
    assert fill_once(b, SITE, g) == "accepted"
    code = tr.posts[-1]["events"][0]["response"]["fields"][0]["value"]
    assert len(code) == 6 and code.isdigit() and not g.setup
    tr.require(form(TOTP), "req_3")
    with pytest.raises(Stop):
        fill_once(b, SITE, g)


def test_uncertain_submission_frozen(pair):
    b, tr, g = pending(pair)
    tr.lose = True
    with pytest.raises(Stop, match="uncertain"):
        fill_once(b, SITE, g)
    assert b.state.outstanding(SITE) == 1 and g.closed
    before = len(tr.posts)
    with pytest.raises(Stop):
        fill_once(b, SITE, g)
    assert len(tr.posts) == before


@pytest.mark.parametrize(
    "case",
    [
        "hold",
        "origin",
        "replay",
        "probe",
        "other_turn",
        "deadline",
        "changed_env",
        "changed_session",
        "unresolved",
    ],
)
def test_no_write_on_mismatch_or_hold(case, pair):
    b, tr, g = pending(pair, signin=case != "probe")
    if case == "hold":
        b.state.record(SITE, "blocked")
    if case == "origin":
        tr.require(form(USER, PASSWORD, origin=None))
    if case == "replay":
        b.state.update(SITE, last_decision="req_1")
    if case == "other_turn":
        g.turn = TURN + "other"
    if case == "deadline":
        g.mono -= 901
    if case == "changed_env":
        tr.session["environment"]["id"] = "recycled"
    if case == "changed_session":
        g.sid = "other"
    if case == "unresolved":
        b.state.reserve(SITE, "unknown")
    before = len(tr.posts)
    with pytest.raises(Stop):
        fill_once(b, SITE, g)
    assert len(tr.posts) == before


def test_current_action_rechecked_after_preparing(pair, monkeypatch):
    b, _, g = pending(pair)
    first = action_for(b, SITE, g)
    changed = {**first, "request_id": "replaced"}
    responses = iter([first, changed])
    monkeypatch.setattr("creator_access.autofill.action_for", lambda *args: next(responses))
    with pytest.raises(Stop, match="changed"):
        fill_once(b, SITE, g)


def test_drive_returns_observation_after_accepted_submission(pair):
    b, tr, g = pending(pair)
    assert drive(b, SITE, g, wait=lambda _: tr.complete()) == "observed"
    assert g.closed


def test_no_auto_approval(pair):
    b, tr, g = pending(pair)
    tr.require({"type": "browser_origin_access", "origin": ORIGIN})
    before = len(tr.posts)
    assert drive(b, SITE, g) == "approval"
    assert g.closed and len(tr.posts) == before


def test_standby_waits_locally_for_one_separate_signin(pair, monkeypatch):
    b, tr = pair
    b.new(SITE, 25)
    g = authorization()
    monkeypatch.setattr("creator_access.autofill.authorize", lambda *_: g)

    def next_action(_):
        if not b.state.session(SITE)["pending"]:
            assert len(tr.posts) == 1
            b.begin(SITE, True)
            tr.require(form(USER, PASSWORD))
        else:
            tr.complete()

    monkeypatch.setattr(time, "sleep", next_action)
    assert run_approved(b, SITE, ORIGIN, True) == "observed"
    assert g.closed and len(tr.posts) == 3


def test_offline_default_and_demo_gates():
    for argv in (["autofill", "instagram", "--confirm"], ["--live", "autofill-demo"]):
        with pytest.raises(Stop):
            run(options().parse_args(argv))


def test_never_send_an_expiring_or_rolled_code(pair, monkeypatch):
    b, tr, g = pending(pair)
    assert fill_once(b, SITE, g) == "accepted"
    tr.require(form(TOTP), "req_2")
    before = len(tr.posts)
    now = [int(time.time() // 30) * 30 + 25]
    monkeypatch.setattr(time, "time", lambda: now[0])
    g.start = now[0] - (time.monotonic() - g.mono)
    assert fill_once(b, SITE, g) == "wait"
    now[0] -= 2
    g.start = now[0] - (time.monotonic() - g.mono)
    checks = []

    def slow_read(*args):
        checks.append(1)
        if len(checks) == 2:
            now[0] += 8
            g.mono -= 8
        return action_for(*args)

    monkeypatch.setattr("creator_access.autofill.action_for", slow_read)
    assert fill_once(b, SITE, g) == "wait"
    assert len(tr.posts) == before and not b.state.outstanding(SITE)
    assert fill_once(b, SITE, g) == "accepted"
    assert len(tr.posts) == before + 1


def test_too_short_setup_key_cannot_be_granted():
    p = Pairing.start(ORIGIN, SID, "environment_1")
    with pytest.raises(Stop):
        p.accept(ticket(p, seed=base64.b32encode(b"1234567890").decode()))


def test_blocked_or_active_remote_session_cannot_pair(pair, monkeypatch):
    b, tr = pair
    b.new(SITE, 25)
    tr.session["status"] = "in_progress"
    monkeypatch.setattr("creator_access.autofill.authorize", lambda *_: pytest.fail("paired"))
    with pytest.raises(Stop, match="not idle"):
        run_approved(b, SITE, ORIGIN, True)


def test_standby_can_be_invoked_for_exact_apex_origin(pair):
    b, tr = pair
    b.new(SITE, 25)
    args = options().parse_args(["--live", "signin", SITE, "--origin", "https://tiktok.com"])
    with pytest.raises(Stop):
        b.begin(SITE, signin=True, origin="https://other.invalid")
    assert b.begin(SITE, signin=True, origin=args.origin) == "running"
    prompt = tr.posts[-1]["events"][0]["input"][0]["content"][0]["text"]
    assert "Inspect https://tiktok.com/" in prompt and "www.tiktok.com" not in prompt


@pytest.mark.parametrize(
    "reason",
    [
        "Security warning. Verify your identity.",
        "Reset your password",
        "Sign in after unusual activity",
        "Please approve access",
        "Change password",
        "Account locked",
        ["Sign in"],
    ],
)
def test_warning_on_an_otherwise_recognized_login_stays_attended(pair, reason):
    b, tr, g = pending(pair)
    tr.require({**form(USER, PASSWORD), "reason": reason})
    before = len(tr.posts)
    with pytest.raises(Stop):
        fill_once(b, SITE, g)
    assert len(tr.posts) == before


def test_never_answer_conflicting_code_prompts(pair):
    b, tr, g = pending(pair)
    assert fill_once(b, SITE, g) == "accepted"
    before = len(tr.posts)
    tr.require({**form(TOTP), "reason": "Enter code from SMS or email"}, "req_2")
    with pytest.raises(Stop):
        fill_once(b, SITE, g)
    assert len(tr.posts) == before


def test_method_selection_then_separate_email_and_password_steps(pair):
    b, tr, g = pending(pair)
    tr.require(
        form(
            options=[
                {"id": "email_code", "label": "Email me a code", "field_ids": []},
                {"id": "password", "label": "Use a password", "field_ids": []},
            ]
        )
    )
    assert fill_once(b, SITE, g) == "accepted"
    res = tr.posts[-1]["events"][0]["response"]
    assert res["selected_option"] == "password"
    assert res["fields"] == []
    tr.require(form(dict(USER, id="email", label="Email address", type="email")), "req_email")
    assert fill_once(b, SITE, g) == "accepted"
    tr.require(form(PASSWORD), "req_password")
    assert fill_once(b, SITE, g) == "accepted"
    assert g.done == {"method", "username", "password"}
    assert not g.username and not g.password
