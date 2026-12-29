"""One login granted to a running owner-controlled Agents API application.

Only the trusted host opens the short-lived compact JWE. Its private key stays
in this process. Credentials go only to a browser_authentication response.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from joserfc import jwe
from joserfc.jwk import RSAKey

from .state import ID, SITES, Stop

PROTECTED = '{"alg":"RSA-OAEP-256","enc":"A256GCM","typ":"cv-fill+jwe"}'
PREFIX = base64.urlsafe_b64encode(PROTECTED.encode()).rstrip(b"=") + b"."
MAX_FILE = 16384
PAIR_SECONDS = 900
MAX_STEPS = 4
DEMO_ORIGIN = "https://studio.example"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _valid_text(value, maximum):
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= maximum
        and not re.search(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", value)
    )


def open_packet(token, key):
    """Accept only the single compact JWE profile used by Creator Vault."""
    if (
        not isinstance(token, bytes)
        or len(token) > MAX_FILE
        or not token.startswith(PREFIX)
        or not re.fullmatch(rb"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){4}", token)
    ):
        raise ValueError
    packet = jwe.decrypt_compact(token, key, algorithms=["RSA-OAEP-256", "A256GCM"])
    obj = json.loads(packet.plaintext)
    return obj


def setup_material(seed):
    if seed:
        if not isinstance(seed, str) or not re.fullmatch("[A-Z2-7]{16,128}", seed):
            raise ValueError
        setup = base64.b32decode(seed + "=" * (-len(seed) % 8))
        if len(setup) < 16 or base64.b32encode(setup).decode().rstrip("=") != seed:
            raise ValueError
    elif seed != "":
        raise ValueError
    else:
        setup = b""
    return setup


@dataclass(slots=True, repr=False)
class Pairing:
    origin: str
    sid: str
    env: str
    raw: bytes
    key: RSAKey | None
    started: float
    deadline: int

    @classmethod
    def start(cls, origin, sid, env):
        if origin not in {DEMO_ORIGIN, *(v for sites in SITES.values() for v in sites)}:
            raise Stop("Choose an exact supported website.")
        if not all(isinstance(v, str) and ID.fullmatch(v) for v in (sid, env)):
            raise Stop("A specific browser and environment are required.")
        key = RSAKey.generate_key(3072)
        end = int(time.time()) + PAIR_SECONDS
        public = {
            "format": "creator-pair/v1",
            "origin": origin,
            "expires": end,
            "challenge": secrets.token_hex(32),
            "public_key": base64.b64encode(key.as_bytes("DER", private=False)).decode("ascii"),
        }
        return cls(
            origin,
            sid,
            env,
            json.dumps(public, separators=(",", ":")).encode(),
            key,
            time.monotonic(),
            end,
        )

    @property
    def fingerprint(self):
        return _sha(self.raw)[:12]

    def accept(self, token):
        key, self.key = self.key, None
        if (
            not key
            or time.monotonic() - self.started >= PAIR_SECONDS
            or not 0 < self.deadline - time.time() <= PAIR_SECONDS
        ):
            raise Stop("Pairing expired or already used. Start again.")
        try:
            obj = open_packet(token, key)
            if (
                set(obj)
                != {
                    "format",
                    "binding",
                    "origin",
                    "username",
                    "password",
                    "seed",
                    "expires",
                    "duration",
                }
                or obj["format"] != "creator-fill/v1"
                or obj["origin"] != self.origin
                or not hmac.compare_digest(obj["binding"], _sha(self.raw))
                or obj["expires"] != self.deadline
                or time.time() >= self.deadline
                or type(obj["duration"]) is not int
                or obj["duration"] not in (900, 28800)
                or not _valid_text(obj["username"], 180)
                or not _valid_text(obj["password"], 512)
            ):
                raise ValueError
            setup = setup_material(obj["seed"])
            now = time.time()
            return Grant(
                self.origin,
                self.sid,
                self.env,
                obj["username"],
                obj["password"],
                setup,
                now,
                time.monotonic(),
                obj["duration"],
            )
        except Exception:  # noqa: BLE001 - redact all upstream data
            raise Stop("Invalid or mismatched approval. Nothing was submitted.") from None


@dataclass(slots=True, repr=False)
class Grant:
    origin: str
    sid: str
    env: str
    username: str
    password: str
    setup: bytes
    start: float
    mono: float
    lifetime: int
    marker: str | None = None
    turn: str | None = None
    done: set[str] = field(default_factory=set)
    used: set[str] = field(default_factory=set)
    closed: bool = False
    last_submit: float = 0

    def close(self):
        self.closed = True
        self.username = self.password = ""
        self.setup = b""

    def valid(self):
        elapsed = time.monotonic() - self.mono
        wall = time.time() - self.start
        if (
            self.closed
            or not 0 <= elapsed < self.lifetime
            or not 0 <= wall < self.lifetime
            or abs(wall - elapsed) > 3
        ):
            raise Stop("Approval expired, already consumed or clock changed.")

    def bind(self, browser, site):
        self.valid()
        row = browser.state.session(site)
        if (
            self.origin not in SITES.get(site, ())
            or not row
            or row["sid"] != self.sid
            or row["env"] != self.env
            or browser.state.hold(site)
            or browser.state.outstanding(site)
        ):
            raise Stop("Session changed, account held or prior submission unresolved.")
        return row

    def pin_turn(self, browser, site):
        row = self.bind(browser, site)
        marker = row["pending"]
        if (
            not marker
            or not re.fullmatch(r"signin_[0-9a-f]{32}", marker)
            or not row["turn"]
            or (self.marker and self.marker != marker)
            or (self.turn and self.turn != row["turn"])
        ):
            raise Stop("Only the authorized sign-in turn can use this approval.")
        self.marker = marker
        self.turn = row["turn"]
        return row


def read_approval(path):
    if path.suffix != ".cvfill" or not path.is_file() or path.is_symlink():
        raise Stop("Choose the encrypted .cvfill download on this host.")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if (
            info.st_uid != os.getuid()
            or info.st_nlink != 1
            or not stat.S_ISREG(info.st_mode)
            or info.st_size > MAX_FILE
        ):
            raise Stop("Use an owner-controlled regular .cvfill file.")
        return f.read(MAX_FILE + 1)


def authorize(pair, directory):
    if not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        raise Stop("Pair in a private terminal on the trusted host.")
    req = directory / ("Creator-Access-" + secrets.token_hex(6) + ".cvpair")
    with req.open("xb") as out:
        out.write(pair.raw)
    try:
        print("Open Creator Vault. Choose your login, then Agent autofill.")
        print("Exact website", pair.origin)
        print("Choose this public pairing request in the vault", str(req))
        print("Match the fingerprint on this terminal", pair.fingerprint)
        print("The pairing request expires in 15 minutes. Never send files or codes in chat.")
        answer = input("Path to your own downloaded .cvfill file (blank cancels) ").strip()
        if not answer:
            raise Stop("Pairing cancelled.")
        return pair.accept(read_approval(Path(answer.strip("'\"")).expanduser()))
    finally:
        req.unlink(missing_ok=True)
        pair.key = None


# Unrecognized field types or labels are for attended review. Never map
# arbitrary text, reset controls, generic verification codes or recovery inputs.
USER_IDS = {
    "user",
    "username",
    "email",
    "identifier",
    "login",
    "email_or_username",
    "username_or_email",
}
USER_LABELS = {
    "email",
    "email address",
    "username",
    "email or username",
    "username or email",
    "phone number, username, or email",
    "phone number, username or email",
    "username or email address",
}
PASSWORD_IDS = {"password", "current_password", "login_password"}
OTP_IDS = {"totp", "authenticator_code", "authenticator_app_code"}
OTP_LABELS = {"authenticator code", "authenticator app code", "authentication app code", "totp"}
REVIEW_REASON = re.compile(
    r"\b(?:alerts?|approv(?:e|al)|blocked|captcha|challenges? (?:to|for) identity|consent|"
    r"denied|disabled|identity check|locked|new device|other account|phishing|recover(?:y)?|"
    r"reset|restrict(?:ed|ion)|security (?:check|notice|review|warning)|suspended|suspicious|"
    r"unrecognized|unusual|unsafe|warnings?|(?:change|new|repeat|reset|set|update) "
    r"(?:the |your |a )?password)\b",
    re.IGNORECASE,
)
OTHER_METHOD = re.compile(
    r"\b(?:email|e-mail|phone|recovery|sms|text message|whatsapp|backup|push)\b", re.IGNORECASE
)


def field_kind(f):
    if not isinstance(f, dict) or f.get("required") is not True:
        raise Stop("Optional or unknown sign-in input. Owner review required.")
    kind = f.get("type")
    ident = f.get("id")
    if not isinstance(ident, str) or not ID.fullmatch(ident):
        raise Stop("Unrecognized sign-in field.")
    label = str(f.get("label", "")).strip().lower()
    if kind in ("email", "username") and ident in USER_IDS and label in USER_LABELS:
        return "username"
    if kind == "password" and ident in PASSWORD_IDS and label in {"password", "current password"}:
        return "password"
    if (
        kind in ("totp", "verification_code", "one_time_code")
        and ident in OTP_IDS
        and label in OTP_LABELS
    ):
        return "totp"
    raise Stop("Unrecognized authentication method. Leave this step for the owner.")


def prepare_response(grant, req, *, private_code=None):
    if (
        not isinstance(req, dict)
        or req.get("type") != "browser_authentication"
        or req.get("credential_origin") != grant.origin
    ):
        raise Stop("Unrecognized website or approval type. No information sent.")
    # Reasons are untrusted. They can only stop a submission, never grant one.
    reason = req.get("reason") or ""
    if not isinstance(reason, str) or len(reason) > 1024 or REVIEW_REASON.search(reason):
        raise Stop("Warning or unexpected login context. Private review required.")
    fields, options = req.get("fields"), req.get("options")
    if not isinstance(fields, list) or not isinstance(options, list) or len(fields) > 2:
        raise Stop("Unknown sign-in form.")
    reply = {"type": "browser_authentication", "action": "submit", "fields": []}
    # The owner grants only a username/password login. Never choose a provider,
    # password reset, email OTP, account switch or a new login method.
    if options:
        if grant.done or len(options) > 6 or not all(isinstance(x, dict) for x in options):
            raise Stop("Choose the login method privately.")
        choices = [x for x in options if x.get("id") == "password"]
        if len(choices) != 1 or str(choices[0].get("label", "")).lower() not in {
            "password",
            "use a password",
            "use password",
            "sign in with password",
        }:
            raise Stop("Choose the login method privately.")
        if choices[0].get("field_ids") != [f.get("id") for f in fields if isinstance(f, dict)]:
            raise Stop("Unrecognized method inputs.")
        reply["selected_option"] = "password"
    values = {}
    for f in fields:
        kind = field_kind(f)
        if kind in values or kind in grant.done:
            raise Stop("Repeated sign-in input. Owner review required.")
        values[kind] = f
    if not values and not options:
        raise Stop("No supported fields.")
    if "password" in grant.done and set(values) != {"totp"}:
        raise Stop("A password was already submitted. Do not retry.")
    if "totp" in values:
        if (
            set(values) != {"totp"}
            or not {"username", "password"} <= grant.done
            or (not grant.setup and private_code is None)
            or (bool(grant.setup) and private_code is not None)
            or OTHER_METHOD.search(reason)
            or time.monotonic() - grant.last_submit > 120
        ):
            raise Stop("Owner verification required.")
        if private_code is None and len(grant.setup) < 16:
            raise Stop("Authenticator enrollment requires attended verification.")
        if private_code is None and time.time() % 30 >= 24:
            return None, set()
    if "password" in values and "username" not in values and "username" not in grant.done:
        raise Stop("Cannot confirm which account is active. Owner review required.")
    for kind, f in values.items():
        if kind == "username":
            v = grant.username
            if f["type"] == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
                raise Stop("Email field does not match the selected login type.")
        elif kind == "password":
            v = grant.password
        elif private_code is not None:
            v = private_code()
        else:
            v = TOTP(grant.setup, 6, SHA1(), 30).generate(int(time.time())).decode("ascii")
        reply["fields"].append({"field_id": f["id"], "value": v})
    return reply, set(values) | ({"method"} if options else set())


def action_for(browser, site, grant):
    row = grant.pin_turn(browser, site)
    obj = browser.current(site)
    actions = obj.get("required_actions", [])
    if (
        obj.get("status") != "requires_action"
        or not isinstance(actions, list)
        or len(actions) != 1
    ):
        raise Stop("Approval changed. Check the current session.")
    a = actions[0]
    if (
        not isinstance(a, dict)
        or a.get("type") != "computer_use_approval_request"
        or a.get("turn_id") != grant.turn
        or not isinstance(a.get("request_id"), str)
        or not ID.fullmatch(a["request_id"])
        or a["request_id"] in grant.used
        or a["request_id"] == row["last_decision"]
    ):
        raise Stop("Unexpected or previously submitted login request.")
    return a


def fill_once(browser, site, grant, *, guard=None, exchange=None):
    """Check fresh server state twice. Reserve before sending, never replay."""
    if len(grant.used) >= MAX_STEPS:
        raise Stop("One sign-in limit reached.")
    a = action_for(browser, site, grant)
    slot = int(time.time()) // 30
    code_end = None

    def checked():
        if guard is None or time.monotonic() - grant.last_submit > 120:
            raise Stop("Verification no longer available.")
        guard()
        if action_for(browser, site, grant) != a:
            raise Stop("Private verification request changed.")

    def private_code():
        nonlocal slot, code_end
        # Reached only for one recognized authenticator field, after a username
        # and password. A new field, turn, session or grant voids the answer.
        value, slot, code_end = exchange(
            checked, lambda: min(
                119 - (time.monotonic() - grant.last_submit),
                grant.lifetime - (time.monotonic() - grant.mono),
            )
        )
        checked()
        return value

    reply, kinds = prepare_response(
        grant, a.get("request"), private_code=private_code if exchange is not None else None
    )
    if reply is None:
        return "wait"
    try:
        if action_for(browser, site, grant) != a:
            raise Stop("The sign-in step changed. Nothing submitted.")
        if guard is not None:
            guard()
            grant.pin_turn(browser, site)
        grant.valid()
        if "totp" in kinds:
            now = time.time()
            if code_end is not None and (
                now * 1000 >= code_end or int(now) // 30 != slot or now % 30 >= 24
            ):
                raise Stop("The verification window closed. No retry.")
            if int(now) // 30 != slot or now % 30 >= 24:
                return "wait"
            if time.monotonic() - grant.last_submit > 120:
                raise Stop("This verification request is no longer current.")
        rid = a["request_id"]
        trace = "fill_" + _sha((grant.sid + "|" + rid).encode())[:32]
        if not browser.state.reserve(site, trace):
            raise Stop("Already handled, uncertain or held.")
        grant.used.add(rid)
        browser.state.update(site, last_decision=rid)
        event = {
            "type": "agent.session.input.computer_use_approval_request_result",
            "request_id": rid,
            "response": reply,
        }
        try:
            browser.api.events.create(grant.sid, events=[event])
        except Exception:  # noqa: BLE001 - redact all upstream data
            grant.close()
            browser.state.record(site, "uncertain")
            raise Stop(
                "Submission receipt uncertain. No retry. Reconcile this request privately."
            ) from None
        browser.state.resolve(site, trace, "confirmed")
        grant.done.update(kinds)
        grant.last_submit = time.monotonic()
        if "username" in kinds:
            grant.username = ""
        if "password" in kinds:
            grant.password = ""
        if "totp" in kinds:
            grant.setup = b""
        return "accepted"
    finally:
        for f in reply.get("fields", []):
            f.clear()
        reply.clear()


def drive(browser, site, grant, *, wait=None, guard=None, exchange=None):
    """Complete at most one pending explicit sign-in turn on a pinned session."""
    try:
        wait = wait or time.sleep
        end = time.monotonic() + 285
        heartbeat = time.monotonic() + 20
        while time.monotonic() < end:
            grant.bind(browser, site)
            if guard is not None and time.monotonic() >= heartbeat:
                guard()
                heartbeat = time.monotonic() + 20
            state = browser.check(site)
            if state == "running":
                wait(2)
                continue
            if state not in {"login", "verification"}:
                return state
            if guard is not None and state == "verification" and not grant.setup and exchange is None:
                return "verification"
            result = fill_once(browser, site, grant, guard=guard, exchange=exchange)
            wait(1 if result == "wait" else 2)
        return browser.state.record(site, "unknown")
    finally:
        grant.close()


def run_approved(browser, site, origin, standby):
    """Pair before a dedicated turn. Standby monitors local state, never the feed."""
    browser.require_api()
    if origin not in SITES[site]:
        raise Stop("Select the exact native site origin for this profile.")
    with browser.state.lock(site):
        row = browser.state.session(site)
        if (
            not row
            or not row["env"]
            or row["pending"]
            or browser.state.hold(site)
            or browser.state.outstanding(site)
        ):
            raise Stop("Use a known idle browser with no security hold or unresolved work.")
        from .hosted import requires

        if requires(browser.current(site), site) != "idle":
            raise Stop("The hosted browser is not idle. Check the session before pairing.")
        pair = Pairing.start(origin, row["sid"], row["env"])
    grant = authorize(pair, browser.state.root)
    try:
        if standby:
            print("Ready for the next explicit sign-in on this session. Ctrl-C revokes approval.")
            while True:
                row = grant.bind(browser, site)
                if row["pending"]:
                    if not row["pending"].startswith("signin_"):
                        raise Stop("An unrelated task started. Approval discarded.")
                    grant.marker = row["pending"]
                    break
                time.sleep(2)
        with browser.state.lock(site):
            row = grant.bind(browser, site)
            if not standby:
                if row["pending"]:
                    raise Stop("The session changed while pairing.")
                status = browser.begin(site, signin=True, origin=origin)
                if status != "running":
                    return status
                grant.marker = browser.state.session(site)["pending"]
            elif row["pending"] != grant.marker:
                raise Stop("The authorized sign-in turn is no longer pending.")
            return drive(browser, site, grant)
    finally:
        grant.close()


def demo(directory):
    """No API client or network. Use only an isolated fictional account."""
    print("Offline only. Pair a fictional login at https://studio.example.")
    grant = authorize(Pairing.start(DEMO_ORIGIN, "demo_session", "demo_environment"), directory)
    try:
        grant.valid()
        reply, fields = prepare_response(
            grant,
            {
                "type": "browser_authentication",
                "credential_origin": DEMO_ORIGIN,
                "options": [],
                "fields": [
                    {"id": x, "type": x, "required": True, "label": x.title()}
                    for x in ("username", "password")
                ],
            },
        )
        if fields != {"username", "password"} or len(reply["fields"]) != 2:
            raise Stop("Fictional login did not match.")
        reply.clear()
        print("Matched a fictional username and password. No credentials displayed or submitted.")
        return 0
    finally:
        grant.close()
