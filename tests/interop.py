"""Pass the actual vault UI's synthetic approval into the companion and a mocked API.
Run from the companion directory with its test dependencies. No provider traffic.
"""
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from creator_access.autofill import Pairing, fill_once
from creator_access.state import Stop
from tests.test_autofill import NAME, PASSWORD, PW, SECRET, TOTP, USER, form
from tests.test_hosted import ORIGIN, SID, SITE, pair, start

fixture = Path(__file__).parent / "ui" / "synthetic-approval.mjs"
with TemporaryDirectory() as d, contextmanager(pair.__wrapped__)(Path(d)) as mocked:
    p = Pairing.start(ORIGIN, SID, "environment_1")
    packet = subprocess.run(
        ["node", str(fixture)], input=p.raw, stdout=subprocess.PIPE, check=True
    ).stdout
    grant = p.accept(packet)
    assert grant.username == NAME and grant.password == PW and grant.setup == SECRET
    assert grant.lifetime == 28800
    try:
        p.accept(packet)
    except Stop:
        pass
    else:
        raise AssertionError("Second use accepted")
    b, tr = start(mocked)
    tr.require(form(USER, PASSWORD))
    assert b.check(SITE) == "login"
    assert fill_once(b, SITE, grant) == "accepted"
    tr.require(form(TOTP), "req_2")
    fixed = int(time.time() // 30) * 30 + 1
    with patch("time.time", return_value=fixed):
        grant.start = fixed - (time.monotonic() - grant.mono)
        assert b.check(SITE) == "verification"
        assert fill_once(b, SITE, grant) == "accepted"
    tr.complete()
    assert b.check(SITE) == "observed"
    assert not grant.username and not grant.password and not grant.setup
    assert all(x not in "\n".join(b.state.db.iterdump()) for x in [NAME, PW, SECRET.decode()])
    grant.close()
print("PASS: UI → sealed download → CLI → simulated login + code → observation. Replay rejected.")
