"""Only in-process synthetic messages. No network or live credentials."""

import base64
import json
import secrets
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from creator_access.private_code import ANSWER, ASK, OneCode
from creator_access.relay import Recipient
from creator_access.standby import options
from creator_access.state import Stop
from tests.test_hosted import ORIGIN, SID, SITE
from tests.test_standby import claim


def config():
    return {
        "mode": "manual",
        "ask": base64.b64encode(secrets.token_bytes(32)).decode(),
        "reply": base64.b64encode(secrets.token_bytes(32)).decode(),
    }


def recipient():
    return Recipient.new(SITE, ORIGIN, "creator", SID, "test_environment", None, False, owner_code=True)


def test_mode_is_deliberate_and_no_seed_is_permitted():
    flags = ["serve", SITE, "--task", "creator", "--live", "--accept-costs"]
    assert not options(flags).owner_code
    assert options(flags + ["--owner-code"]).owner_code
    with pytest.raises(SystemExit):
        options(flags + ["--owner-code", "--allow-code"])
    with pytest.raises(Stop):
        Recipient.new(SITE, ORIGIN, "creator", SID, "test_environment", None, True, owner_code=True)
    slot = recipient()
    assert json.loads(slot.pair.raw)["format"] == "creator-standby/v2"
    grant = slot.accept(claim(slot, True, {
        "seed": "", "format": "creator-standby-fill/v2", "authenticator": config(),
    }))
    assert slot.channel and not grant.setup
    channel = slot.channel
    slot.close()
    assert channel.consumed and not channel.ask_key and not channel.reply_key
    grant.close()


@pytest.mark.parametrize("case", ["seed", "missing", "downgrade", "same", "wrong", "short", "unknown", "extra"])
def test_invalid_envelopes_use_up_the_pair(case):
    slot = recipient()
    opts = config()
    body = {"format": "creator-standby-fill/v2", "authenticator": opts, "seed": ""}
    if case == "seed":
        del body["seed"]
    elif case == "missing":
        del body["authenticator"]
    elif case == "downgrade":
        body = {}
    elif case == "same":
        opts["reply"] = opts["ask"]
    elif case == "wrong":
        opts["reply"] = ["x"]
    elif case == "short":
        opts["ask"] = "AAAA"
    elif case == "unknown":
        opts["mode"] = "sms"
    elif case == "extra":
        opts["url"] = "fictional.invalid"
    with pytest.raises(Stop):
        slot.accept(claim(slot, True, body))
    assert slot.pair.key is None and slot.channel is None


@pytest.mark.parametrize("case", [
    "ok", "wrong-key", "bad-tag", "other-run", "other-host", "wrong-scope", "expired",
    "wrong-mode", "replayed-step", "later-step", "not-digits", "unicode", "missing", "extra",
    "no-time", "held", "uncertain", "no-answer", "delayed", "wrong-receipt",
])
def test_bound_private_exchange(case, monkeypatch):
    clock = [1800000002]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    run = secrets.token_hex(16)
    host = secrets.token_hex(12)
    opts = config()
    channel = OneCode.accept(opts, run, host, (clock[0] + 180) * 1000)
    calls, body = [], {}

    def check():
        if case == "held":
            raise Stop("fixture")

    def send(op, **fields):
        calls.append(op)
        if op == "askCode":
            if case == "uncertain":
                raise OSError("mock")
            packet = base64.b64decode(fields["packet"])
            clear = AESGCM(base64.b64decode(opts["ask"])).decrypt(packet[:12], packet[12:], ASK)
            body.update(json.loads(clear))
            assert body == {
                "challenge": fields["challenge"], "end": fields["end"],
                "run": run, "host": host, "mode": opts["mode"],
            }
            assert body["end"] <= (clock[0]+90)*1000
            return {"waiting": case != "wrong-receipt"}
        assert op == "takeCode" and fields == {"challenge": body["challenge"]}
        if case == "no-answer":
            return {"waiting": True}
        body.update(value="009318", step=clock[0] // 30)
        if case == "delayed":
            clock[0] += 100
        mutations = {
            "other-run":{"run":secrets.token_hex(16)}, "other-host":{"host":secrets.token_hex(12)},
            "wrong-scope":{"challenge":secrets.token_hex(16)}, "expired":{"end":body["end"]-1},
            "wrong-mode":{"mode":"saved"}, "replayed-step":{"step":body["step"]-1},
            "later-step":{"step":body["step"]+1}, "not-digits":{"value":"12345"},
            "unicode":{"value":"００９３１８"}, "extra":{"password":"fictional"},
        }
        body.update(mutations.get(case, {}))
        if case == "missing":
            del body["step"]
        key = base64.b64decode(opts["ask" if case == "wrong-key" else "reply"])
        iv = secrets.token_bytes(12)
        sealed = iv + AESGCM(key).encrypt(iv, json.dumps(body).encode(), ANSWER)
        if case == "bad-tag":
            sealed = sealed[:-1] + bytes([sealed[-1]^1])
        return {"packet":base64.b64encode(sealed).decode()}

    args = (send, check, lambda _: None, lambda: 5 if case == "no-time" else 100)
    if case == "ok":
        assert channel.exchange(*args) == ("009318", clock[0]//30, body["end"])
    else:
        with pytest.raises(Stop, match="No retry"):
            channel.exchange(*args)
    assert not channel.ask_key and not channel.reply_key and channel.consumed
    assert calls.count("askCode") <= 1 and calls.count("takeCode") <= 31
    if case in ("no-time","held"):
        assert calls == []
    with pytest.raises(Stop, match="closed"):
        channel.exchange(*args)
