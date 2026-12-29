"""One short-lived authenticator exchange, scoped to an approved login.

The unlocked owner worker and this process alone hold the two independent
one-use keys delivered inside the original login JWE. Nothing in this module
takes a website, field name or provider request ID from the relay.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .state import Stop

ASK = b"creator-authenticator/request/v1"
ANSWER = b"creator-authenticator/answer/v1"


def decode(text, size=None):
    if not isinstance(text, str) or len(text) > 1024:
        raise ValueError
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode() != text or (size and len(raw) != size):
        raise ValueError
    return raw


@dataclass(slots=True, repr=False)
class OneCode:
    mode: str
    ask_key: bytes
    reply_key: bytes
    run: str
    host: str
    expires: int
    consumed: bool = False

    @classmethod
    def accept(cls, options, run, host, expires):
        if (
            type(options) is not dict
            or set(options) != {"mode", "ask", "reply"}
            or options["mode"] not in ("saved", "manual")
            or options["ask"] == options["reply"]
        ):
            raise ValueError
        return cls(
            options["mode"], decode(options["ask"], 32), decode(options["reply"], 32),
            run, host, expires,
        )

    def close(self):
        self.ask_key = self.reply_key = b""
        self.consumed = True

    def exchange(self, send, recheck, wait, remaining):
        """An uncertain post, lost reply or changed prompt ends this exchange."""
        if self.consumed:
            raise Stop("The private verification step is closed.")
        self.consumed = True
        try:
            recheck()
            now = time.time()
            limit = min(90, remaining())
            end = min(self.expires, int((now + limit) * 1000))
            if end <= (now + 8) * 1000:
                raise ValueError
            monotonic_end = time.monotonic() + limit
            challenge = secrets.token_hex(16)
            scope = {
                "run": self.run, "host": self.host, "mode": self.mode,
                "challenge": challenge, "end": end,
            }
            nonce = secrets.token_bytes(12)
            packet = nonce + AESGCM(self.ask_key).encrypt(
                nonce, json.dumps(scope, separators=(",", ":")).encode("ascii"), ASK
            )
            self.ask_key = b""
            if send(
                "askCode", challenge=challenge, end=end, packet=base64.b64encode(packet).decode()
            ) != {"waiting": True}:
                raise ValueError

            # Only status reads may repeat. Each read is scoped to this lease.
            # The relay consumes a submitted answer before returning it.
            for _ in range(31):
                if time.time() * 1000 >= end or time.monotonic() >= monotonic_end:
                    break
                reply = send("takeCode", challenge=challenge)
                if reply == {"waiting": True}:
                    wait(3)
                    continue
                if set(reply) != {"packet"}:
                    raise ValueError
                ciphertext = decode(reply["packet"])
                clear = AESGCM(self.reply_key).decrypt(ciphertext[:12], ciphertext[12:], ANSWER)
                body = json.loads(clear)
                code = body.pop("value")
                step = body.pop("step")
                if (
                    body != scope
                    or type(body["end"]) is not int
                    or type(step) is not int
                    or not isinstance(code, str)
                    or not re.fullmatch("[0-9]{6}", code)
                    or time.monotonic() >= monotonic_end
                    or time.time() * 1000 >= end
                    or step != int(time.time()) // 30
                ):
                    raise ValueError
                return code, step, end
            raise ValueError
        except Exception:
            raise Stop("Verification expired or changed. No retry.") from None
        finally:
            self.close()
