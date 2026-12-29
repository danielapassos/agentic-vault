"""A synthetic offline relying service. No social site, real enrollment or external requests."""

import json
import secrets
import time
from dataclasses import replace

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from .authenticator import DIGITS, PERIOD, Challenge, LoginGrant, Result, Scope


class LocalService:
    def __init__(self, key, challenge, clock):
        self.pending = challenge
        self.verifier = TOTP(key, DIGITS, SHA1(), PERIOD)
        self.clock = clock
        self.count = 0

    def current(self, request_id):
        if self.pending and self.pending.request_id == request_id:
            return self.pending
        return None

    def verify_current(self, challenge, value):
        now = int(self.clock())
        if challenge != self.pending or not challenge.issued_at <= now < challenge.expires_at:
            return False
        self.count += 1
        self.pending = None
        try:
            self.verifier.verify(value, now)
        except InvalidToken:
            return False
        return True


def exercise():
    # A logical clock avoids a flaky test around a real wall-clock boundary.
    start = int(time.time()) // PERIOD * PERIOD
    clock = [start]

    def now():
        return clock[0]

    key = secrets.token_bytes(20)
    scope = Scope("https://creator.example", "demo_account", "demo_session", "morning")
    challenge = Challenge("single_login", scope, "totp", start, start + 120)
    service = LocalService(key, challenge, now)
    grant = LoginGrant(
        scope=scope, key=key, authority=service, lifetime=180, uses=2, clock=now, monotonic=now
    )
    service.pending = replace(challenge, scope=replace(scope, account_id="different"))
    mismatch = grant.attempt(challenge.request_id)
    service.pending = challenge
    clock[0] = start + 28
    near = grant.attempt(challenge.request_id)
    clock[0] = start + 30
    outcome = grant.attempt(challenge.request_id)
    duplicate = grant.attempt(challenge.request_id)
    service.pending = replace(challenge, request_id="fresh_login", issued_at=start + 30)
    too_soon = grant.attempt("fresh_login")
    clock[0] = start + 60
    fresh = grant.attempt("fresh_login")
    passed = (
        mismatch == Result.REFUSED
        and near == Result.WAIT
        and outcome == Result.VERIFIED
        and duplicate == Result.USED
        and too_soon == Result.WAIT
        and fresh == Result.VERIFIED
        and service.count == 2
    )
    return {
        "mode": "synthetic_offline",
        "different_account": mismatch,
        "near_rotation": near,
        "approved_request": outcome,
        "repeat_request": duplicate,
        "same_interval": too_soon,
        "fresh_request": fresh,
        "submissions": service.count,
        "passed": passed,
    }


def run(as_json=False):
    result = exercise()
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print("Offline authenticator · disposable test account")
        for name, value in list(result.items())[1:]:
            print(f"  {name.replace('_', ' ').capitalize()} · {value}")
    return 0 if result["passed"] else 1
