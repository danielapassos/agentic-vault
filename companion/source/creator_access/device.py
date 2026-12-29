"""Outbound, signed presence for the private Site. No social or OpenAI keys here.

The persistent device identity can only identify a host and its ephemeral
public pairing key. It is separate from every one-run decryption key.
"""

from __future__ import annotations

import base64
import json
import os
import time
from contextlib import suppress

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .relay import TASKS, digest, read_credential
from .state import SITES, Stop, private_dir

INTERVAL = 25
STATES = ("link_only", "available", "waiting", "busy", "review", "offline")


def compact(parts):
    return json.dumps(parts, separators=(",", ":")).encode("ascii")


def identity_file(directory, platform, task, *, create=False):
    """A damaged or missing identity is never silently replaced on a lookup."""
    if (
        platform not in SITES
        or task not in TASKS
        or (task == "threads_reader" and platform != "threads")
    ):
        raise Stop("Unsupported device scope.")
    root = private_dir(directory)
    path = root / (platform + "-" + task + ".device")
    if create and not os.path.lexists(path):
        key = ec.generate_private_key(ec.SECP256R1())
        data = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Owner-only, exclusive creation. Never overwrite another identity.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            with os.fdopen(os.open(path, flags, 0o600), "wb") as out:
                out.write(base64.b64encode(data))
                out.flush()
                os.fsync(out.fileno())
        except FileExistsError:
            pass
    try:
        raw = base64.b64decode(read_credential(path), validate=True)
        key = serialization.load_der_private_key(raw, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise TypeError
        return Device(key, platform, task)
    except Exception:  # noqa: BLE001 - never include key material
        raise Stop("Private host identity missing or invalid. Check the installation.") from None


class Device:
    def __init__(self, key, platform, task):
        if (
            platform not in SITES
            or task not in TASKS
            or (task == "threads_reader" and platform != "threads")
        ):
            raise Stop("Unsupported device scope.")
        self._key = key
        self.platform = platform
        self.task = task
        self.last = 0
        self.public = (
            key.public_key()
            .public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
            .hex()
        )
        self.device = digest(compact(["creator-link/v1", self.public, task, platform]))[:32]

    @property
    def display(self):
        return "CVH-" + "-".join(self.device[i : i + 4].upper() for i in range(0, 32, 4))

    def presence(self, state, slot=None):
        if state not in STATES or (state == "waiting") != (slot is not None):
            raise Stop("Invalid presence.")
        if slot is not None and (
            not isinstance(slot, str)
            or len(slot) != 24
            or any(c not in "0123456789abcdef" for c in slot)
        ):
            raise Stop("Invalid public pairing fingerprint.")
        stamp = max(time.time_ns() // 1_000_000, self.last + 1)
        self.last = stamp
        msg = compact(["creator-presence/v1", self.device, stamp, state, slot])
        der = self._key.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return {
            "op": "presence",
            "device": self.device,
            "key": self.public,
            "platform": self.platform,
            "task": self.task,
            "stamp": stamp,
            "state": state,
            "slot": slot,
            "signature": signature.hex(),
        }

    def send(self, relay, state, slot=None):
        reply = relay.post(self.presence(state, slot))
        if (
            type(reply) is not dict
            or set(reply) != {"accepted", "prepare"}
            or reply["accepted"] is not True
            or type(reply["prepare"]) is not bool
            or (reply["prepare"] and state != "available")
        ):
            raise Stop("Unexpected host link response.")
        return reply["prepare"]


def probe(relay):
    """No local persistence. The Site verifies this ephemeral device without enrolling it."""
    device = Device(ec.generate_private_key(ec.SECP256R1()), "instagram", "creator")
    ping = device.presence("link_only")
    ping["op"] = "probe"
    reply = relay.post(ping)
    if (
        type(reply) is not dict
        or set(reply) != {"protocol", "signatureVerified", "store", "runCreated", "linked"}
        or reply["protocol"] != "creator-link/v1"
        or reply["signatureVerified"] is not True
        or reply["store"] != "available"
        or reply["runCreated"] is not False
        or reply["linked"] is not False
    ):
        raise Stop("Signed connection check unavailable.")


def presence_state(host):
    """Availability means only that the operator enabled pairing on this host.

    Only the existing pair path can inspect the remote session. Every
    browser check and submission still passes the existing live guards.
    """
    if host.slot:
        if host.state == "waiting":
            return "waiting", host.slot.host
        return "busy", None
    if host.state not in {"idle", "closed", "observed"}:
        return "review", None
    state, site = host.browser.state, host.site
    row = state.session(site)
    observations = state.latest(site)
    if observations and observations[0]["state"] not in {"idle", "observed"}:
        return "review", None
    if (
        not row
        or row["sid"].startswith("create_")
        or not row["env"]
        or row["pending"]
        or state.hold(site)
        or state.outstanding(site)
    ):
        return "review", None
    return "available", None


def emit(device, relay, host=None):
    """The one supported remote instruction prepares a public pairing key.

    Never run the approval, consume a ticket or create a browser here.
    A lost response never automatically repeats a pairing instruction.
    """
    if host is None:
        device.send(relay, "link_only")
        return
    if device.platform != host.site or device.task != host.task or relay is not host.relay:
        raise Stop("Host scope mismatch.")
    state, slot = presence_state(host)
    if device.send(relay, state, slot):
        if presence_state(host) != ("available", None):
            raise Stop("Pairing unavailable.")
        try:
            host.pair()
        except Exception:  # noqa: BLE001 - human review before trying again
            host.stop("review")
        device.send(relay, *presence_state(host))


def link_loop(device, relay, *, wait=time.sleep):
    """Site connection only. No browser client and no credentials except the Site token."""
    try:
        while True:
            try:
                emit(device, relay)
            except Stop:
                # A later heartbeat is a new observation. Never resend an old proof.
                pass
            wait(INTERVAL)
    finally:
        with suppress(Exception):
            device.send(relay, "offline")
