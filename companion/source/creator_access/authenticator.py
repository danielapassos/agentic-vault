"""Local RFC 6238 authenticator for owner-authorized login challenges.

Run in a trusted owner process. The agent may only request a check by opaque ID.
The relying service, never a model, supplies the challenge, target and verifier.
This module neither operates a browser nor has an HTTP client.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP

PERIOD = 30
DIGITS = 6
MIN_REMAINING = 5
MAX_APPROVAL = 8 * 60 * 60
ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


class Result(StrEnum):
    VERIFIED = "verified"
    DECLINED = "declined"
    EXPIRED = "expired"
    REFUSED = "refused"
    USED = "approval_used"
    WAIT = "wait_for_next_interval"
    UNKNOWN = "outcome_unknown"
    UNAVAILABLE = "challenge_unavailable"


@dataclass(frozen=True, slots=True)
class Scope:
    origin: str
    account_id: str = field(repr=False)
    session_id: str = field(repr=False)
    task_id: str = field(repr=False)

    def __post_init__(self):
        parsed = urlsplit(self.origin)
        if (
            not parsed.hostname
            or self.origin != "https://" + parsed.hostname
            or not re.fullmatch(r"[a-z0-9.-]+", parsed.hostname)
            or any(
                not x or len(x) > 63 or x.startswith("-") or x.endswith("-")
                for x in parsed.hostname.split(".")
            )
            or not all(
                isinstance(v, str) and ID.fullmatch(v)
                for v in (self.account_id, self.session_id, self.task_id)
            )
        ):
            raise ValueError("A specific HTTPS origin, account, session and task are required.")


@dataclass(frozen=True, slots=True)
class Challenge:
    request_id: str = field(repr=False)
    scope: Scope
    method: str
    issued_at: int
    expires_at: int


class Authority(Protocol):
    """A trusted service that verifies its own *current* challenge atomically."""

    def current(self, request_id: str) -> Challenge | None: ...
    def verify_current(self, challenge: Challenge, value: bytes) -> bool: ...


class LoginGrant:
    """One owner-issued capability. No secret export or automatic retries.

    A new process requires new owner approval. Keep the object and the Authority
    on the trusted side of the application boundary. Never put them in a prompt.
    """

    def __init__(
        self,
        *,
        scope: Scope,
        key: bytes,
        authority: Authority,
        lifetime: int,
        uses: int = 1,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        if type(lifetime) is not int or not 1 <= lifetime <= MAX_APPROVAL:
            raise ValueError("Approval lifetime must be between one second and eight hours.")
        if type(uses) is not int or not 1 <= uses <= 1 + lifetime // PERIOD:
            raise ValueError("Choose a positive request limit within the approval window.")
        if not isinstance(scope, Scope):
            raise TypeError("A verified scope is required.")
        if not isinstance(key, bytes) or len(key) < 20:
            raise ValueError("Use an enrolled authenticator key of at least 160 bits.")
        self._clock = clock
        self._mono = monotonic
        self._start = clock()
        self._start_mono = monotonic()
        self._life = lifetime
        self._remaining = uses
        self._spent: set[str] = set()
        self._last_interval = -1
        self._scope = scope
        self._authority = authority
        self._signer = TOTP(key, DIGITS, SHA1(), PERIOD)
        self._lock = threading.Lock()

    def __reduce__(self):
        raise TypeError("Login grants cannot be serialized.")

    def revoke(self):
        with self._lock:
            self._signer = None

    def _time_ok(self, wall):
        elapsed = self._mono() - self._start_mono
        return (
            0 <= elapsed < self._life
            and self._start <= wall < self._start + self._life
            and abs(wall - self._start - elapsed) < 2
        )

    def _match(self, c, request_id, wall):
        return (
            isinstance(c, Challenge)
            and c.request_id == request_id
            and c.scope == self._scope
            and c.method == "totp"
            and type(c.issued_at) is int
            and type(c.expires_at) is int
            and int(self._start) <= c.issued_at <= wall < c.expires_at
            and 0 < c.expires_at - c.issued_at <= 300
        )

    def attempt(self, request_id: str) -> Result:
        """Return a verdict only. Do not trust URLs, account names or fields from a model."""
        if not isinstance(request_id, str) or not ID.fullmatch(request_id):
            return Result.REFUSED
        with self._lock:
            if self._signer is None or request_id in self._spent:
                return Result.USED
            if not self._time_ok(self._clock()):
                self._signer = None
                return Result.EXPIRED
            try:
                first = self._authority.current(request_id)
                if not self._match(first, request_id, self._clock()):
                    return Result.REFUSED
                current = self._authority.current(request_id)
            except Exception:  # noqa: BLE001 - never surface provider text
                return Result.UNAVAILABLE
            wall = self._clock()
            if not self._time_ok(wall):
                self._signer = None
                return Result.EXPIRED
            if first != current or not self._match(current, request_id, wall):
                return Result.REFUSED
            if current.expires_at - wall < MIN_REMAINING:
                return Result.EXPIRED
            interval = int(wall) // PERIOD
            if interval <= self._last_interval or PERIOD - wall % PERIOD < MIN_REMAINING:
                return Result.WAIT
            # Never sign the same request twice. Freeze all further issuance
            # while a result is outstanding, even on an interrupted call.
            signer, self._signer = self._signer, None
            self._remaining -= 1
            self._spent.add(request_id)
            self._last_interval = interval
            try:
                accepted = self._authority.verify_current(current, signer.generate(int(wall)))
            except Exception:  # noqa: BLE001 - omit secrets and freeze after an uncertain delivery
                return Result.UNKNOWN
            if accepted is True:
                if self._remaining > 0 and self._time_ok(self._clock()):
                    self._signer = signer
                return Result.VERIFIED
            if accepted is False:
                return Result.DECLINED
            return Result.UNKNOWN
