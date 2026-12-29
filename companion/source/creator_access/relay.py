"""Owner-controlled, outbound-only private Site transport and pairing.

No web server, remote shell, social API token, vault passphrase or shared
decryption key. A server may deliver one opaque envelope to one process.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from .autofill import (
    MAX_FILE,
    PAIR_SECONDS,
    Grant,
    Pairing,
    _valid_text,
    open_packet,
    setup_material,
)
from .private_code import OneCode
from .state import SITES, Stop

SITE_URL = "https://vault.example.invalid/api/standby-host"
TASKS = ("creator", "trends", "threads_reader")
WINDOW = 8 * 3600
RUN_ID = re.compile(r"[0-9a-f]{32}")
RESULTS = {
    "observed",
    "signed_out",
    "verification",
    "approval",
    "blocked",
    "unknown",
    "uncertain",
    "review",
    "unreachable",
    "recycled",
    "budget",
    "expired",
    "changed",
}


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def read_credential(path: Path) -> str:
    """Read one raw service credential. Refuse links, shared or oversized files."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size > 8192
            ):
                raise ValueError
            value = source.read(8193).decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,8192}\n?", value):
            raise ValueError
        return value.rstrip("\n")
    except (UnicodeError, OSError, ValueError):
        raise Stop("Supply each service credential in its own private file.") from None


class Relay:
    """No redirects, retries, cookies, provider credentials or arbitrary URLs."""

    def __init__(self, token: str, *, transport=None, site_system_network=False):
        # Direct by default. Only a trusted operator can opt the fixed Site
        # origin into a managed HTTPS proxy and its certificate store. This
        # setting never reaches the OpenAI client or changes TLS verification.
        if type(site_system_network) is not bool:
            raise Stop("Choose a supported Site network mode.")
        for name in ("httpx", "httpcore"):
            logging.getLogger(name).setLevel(logging.CRITICAL)
        # Do not let the public sample forward a Site credential anywhere.
        if SITE_URL.startswith("https://vault.example.invalid/") and not isinstance(
            transport, httpx.MockTransport
        ):
            raise Stop("The example Site is offline. Real relay traffic is disabled.")
        self._token = token
        self._client = httpx.Client(
            transport=transport, timeout=10, follow_redirects=False, trust_env=site_system_network
        )

    def close(self):
        self._client.close()
        self._token = ""

    def post(self, request: dict):
        try:
            if not self._token:
                raise ValueError
            headers = {
                "OAI-Sites-Authorization": "Bearer " + self._token,
                "X-Creator-Host": "1",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "Cache-Control": "no-store",
            }
            self._client.cookies.clear()
            with self._client.stream("POST", SITE_URL, headers=headers, json=request) as r:
                if (
                    r.status_code != 200
                    or r.headers.get("content-type", "").split(";")[0] != "application/json"
                    or r.headers.get("content-encoding", "identity") != "identity"
                ):
                    raise ValueError
                raw = bytearray()
                for block in r.iter_bytes():
                    if len(raw) + len(block) > MAX_FILE + 2048:
                        raise ValueError
                    raw.extend(block)
                data = json.loads(raw)
                if type(data) is not dict:
                    raise ValueError
                return data
        except Exception:  # noqa: BLE001 - redact all untrusted response data
            # Remote failures can contain headers and plaintext fragments.
            raise Stop("Private Site response unavailable. No automatic replay.") from None


@dataclass(slots=True, repr=False)
class Recipient:
    pair: Pairing
    task: str
    proof: str
    allow_code: bool
    started: float
    baseline: str | None
    owner_code: bool = False
    channel: OneCode | None = None

    @classmethod
    def new(cls, site, origin, task, sid, env, baseline, allow_code, *, owner_code=False):
        if (
            origin not in SITES.get(site, ())
            or task not in TASKS
            or (task == "threads_reader" and site != "threads")
            or type(allow_code) is not bool
            or type(owner_code) is not bool
            or (owner_code and allow_code)
        ):
            raise Stop("Choose one supported task, exact origin and platform.")
        proof = secrets.token_hex(32)
        pair = Pairing.start(origin, sid, env)
        descriptor = json.loads(pair.raw)
        descriptor.update(
            format="creator-standby/v2" if owner_code else "creator-standby/v1",
            task=task,
            challenge=digest(proof.encode("ascii")),
            allow_code=allow_code or owner_code,
        )
        pair.raw = json.dumps(descriptor, separators=(",", ":")).encode("ascii")
        return cls(pair, task, proof, allow_code, time.time(), baseline, owner_code)

    @property
    def host(self):
        return digest(self.pair.raw)[:24]

    def close(self):
        self.pair.key = None
        self.proof = ""
        if self.channel:
            self.channel.close()
            self.channel = None

    def request(self, relay, op, **payload):
        if not self.proof:
            raise Stop("Host pairing closed.")
        return relay.post({"op": op, "host": self.host, "proof": self.proof, **payload})

    def register(self, relay):
        data = self.request(relay, "register", descriptor=self.pair.raw.decode("ascii"))
        if data != {"state": "waiting"}:
            raise Stop("Host not registered.")

    def valid(self):
        elapsed = time.monotonic() - self.pair.started
        wall = time.time() - self.started
        if (
            not self.proof
            or not 0 <= elapsed < WINDOW + PAIR_SECONDS
            or not 0 <= wall < WINDOW + PAIR_SECONDS
            or abs(wall - elapsed) > 3
        ):
            raise Stop("Host registration expired or clock changed.")

    def accept(self, claim):
        """Consume the process key even on invalid delivery. Never replay a claim."""
        key, self.pair.key = self.pair.key, None
        try:
            self.valid()
            if (
                key is None
                or set(claim) != {"state", "run", "lease", "expires", "code", "ticket"}
                or claim["state"] != "claimed"
                or not all(RUN_ID.fullmatch(claim[name]) for name in ("run", "lease"))
                or type(claim["code"]) is not bool
                or (claim["code"] and not (self.allow_code or self.owner_code))
                or type(claim["expires"]) is not int
                or claim["expires"] > (self.pair.deadline + WINDOW) * 1000
                or not isinstance(claim["ticket"], str)
                or len(claim["ticket"]) > MAX_FILE
            ):
                raise ValueError
            body = open_packet(claim["ticket"].encode("ascii"), key)
            one_code = self.owner_code and claim["code"]
            if (
                set(body)
                != {
                    "format",
                    "run",
                    "binding",
                    "origin",
                    "expires",
                    "username",
                    "password",
                    "seed",
                }
                | ({"authenticator"} if one_code else set())
                or body["format"] != ("creator-standby-fill/v2" if one_code else "creator-standby-fill/v1")
                or body["origin"] != self.pair.origin
                or not hmac.compare_digest(body["binding"], digest(self.pair.raw))
                or body["run"] != claim["run"]
                or type(body["expires"]) is not int
                or body["expires"] != claim["expires"]
                or not _valid_text(body["username"], 180)
                or not _valid_text(body["password"], 512)
            ):
                raise ValueError
            setup = setup_material(body["seed"])
            if bool(setup) != (claim["code"] and not one_code):
                raise ValueError
            now = time.time()
            remaining = body["expires"] / 1000 - now
            if not 1 < remaining <= WINDOW + 3:
                raise ValueError
            if one_code:
                if remaining > 900 + 3:
                    raise ValueError
                self.channel = OneCode.accept(
                    body["authenticator"], body["run"], self.host, body["expires"]
                )
            return Grant(
                self.pair.origin,
                self.pair.sid,
                self.pair.env,
                body["username"],
                body["password"],
                setup,
                now,
                time.monotonic(),
                min(int(remaining), 285),
            )
        except Exception:  # noqa: BLE001 - redact all untrusted response data
            raise Stop("Sealed approval did not match this host or time window.") from None
