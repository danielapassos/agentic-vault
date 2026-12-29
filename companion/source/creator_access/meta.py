"""Read-only Meta OAuth. A server-held wrapping key is required for durable tokens."""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

import httpx

from .state import Stop


@dataclass(frozen=True)
class Provider:
    authorize: str
    exchange: str
    graph: str
    grant: str
    scope: str
    identity: str
    fields: str


PROVIDERS = {
    "instagram": Provider(
        "https://www.instagram.com/oauth/authorize",
        "https://api.instagram.com/oauth/access_token",
        "https://graph.instagram.com",
        "ig",
        "instagram_business_basic",
        "/v27.0/me",
        "user_id,username",
    ),
    "threads": Provider(
        "https://threads.com/oauth/authorize",
        "https://graph.threads.com/oauth/access_token",
        "https://graph.threads.com",
        "th",
        "threads_basic",
        "/v1.0/me",
        "id,username",
    ),
}
DAY = 86400


class MetaError(Stop):
    def __init__(self, state="meta_error"):
        self.state = state
        super().__init__("Meta connection needs attention. See local status.")


@dataclass(frozen=True)
class Config:
    site: str
    app_id: str
    app_secret: str = field(repr=False)
    callback: str
    username: str

    def __post_init__(self):
        p = urlsplit(self.callback)
        if (
            self.site not in PROVIDERS
            or not re.fullmatch(r"[0-9]+", self.app_id)
            or not self.app_secret
            or not self.username
            or not re.fullmatch(r"[A-Za-z0-9_.]{1,64}", self.username)
            or p.scheme != "https"
            or not p.hostname
            or p.username is not None
            or p.password is not None
            or p.query
            or p.fragment
            or p.path != "/oauth/" + self.site
            or not self.callback.isascii()
            or not re.fullmatch(r"[a-z0-9.-]+(:[0-9]+)?", p.netloc)
        ):
            raise Stop("Check the Meta app settings, expected username and HTTPS redirect URI.")

    @classmethod
    def load(cls, site):
        prefix = site.upper() + "_"
        return cls(
            site,
            *(
                os.getenv(prefix + n, "")
                for n in ("APP_ID", "APP_SECRET", "REDIRECT_URI", "USERNAME")
            ),
        )


class SealedStore:
    def __init__(self, state, wrapping_key):
        try:
            from cryptography.fernet import Fernet

            self.box = Fernet(wrapping_key)
        except (ImportError, ValueError, TypeError):
            raise Stop(
                "Configure Meta dependencies and a server-side CREATOR_TOKEN_KEY."
            ) from None
        self.db = state.db
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS tokens(site TEXT PRIMARY KEY, blob BLOB NOT NULL)"
        )

    def put(self, config, entry):
        blob = self.box.encrypt(
            json.dumps(
                {
                    "site": config.site,
                    "app": config.app_id,
                    "owner": config.username.lower(),
                    "entry": entry,
                }
            ).encode()
        )
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO tokens VALUES(?,?)", (config.site, blob))

    def get(self, config):
        row = self.db.execute("SELECT blob FROM tokens WHERE site=?", (config.site,)).fetchone()
        if not row:
            return None
        try:
            data = json.loads(self.box.decrypt(row[0]))
        except Exception:  # noqa: BLE001 - no credential details in errors
            raise Stop(
                "Could not open this token. Check the server secret and stored state."
            ) from None
        if (data["site"], data["app"], data["owner"]) != (
            config.site,
            config.app_id,
            config.username.lower(),
        ):
            raise MetaError("wrong_account")
        return data["entry"]


class Meta:
    def __init__(self, config, state, vault, http=None, now=time.time):
        self.config = config
        self.provider = PROVIDERS[config.site]
        self.state = state
        self.vault = vault
        self.now = now
        # Meta's exchange endpoints use query parameters. Never log request URLs.
        for name in ("httpx", "httpcore", "httpx2"):
            logging.getLogger(name).setLevel(logging.CRITICAL)
        self.http = http or httpx.Client(timeout=12, trust_env=False, follow_redirects=False)
        self.pending = None

    def request(self, method, url, **kwargs):
        try:
            response = self.http.request(method, url, follow_redirects=False, **kwargs)
            if response.status_code == 429:
                raise MetaError("limited")
            payload = response.json()
            if (
                isinstance(payload, dict)
                and isinstance(payload.get("error"), dict)
                and payload["error"].get("code") == 190
            ):
                raise MetaError("expired")
            if response.status_code != 200 or not isinstance(payload, dict) or "error" in payload:
                raise MetaError()
            return payload
        except (ValueError, httpx.HTTPError):
            raise MetaError() from None

    def begin(self):
        if self.state.hold(self.config.site):
            raise Stop("Review the security hold first.")
        self.vault.get(self.config)
        nonce = secrets.token_urlsafe(32)
        cookie = secrets.token_urlsafe(32)
        self.pending = (nonce, cookie, self.now() + 600)
        query = {
            "client_id": self.config.app_id,
            "redirect_uri": self.config.callback,
            "response_type": "code",
            "scope": self.provider.scope,
            "state": nonce,
        }
        return self.provider.authorize + "?" + urlencode(query), cookie

    def verify(self, token, expected_id=None):
        p = self.provider
        profile = self.request(
            "GET",
            p.graph + p.identity,
            params={"fields": p.fields},
            headers={"Authorization": "Bearer " + token},
        )
        uid = str(profile.get("user_id" if self.config.site == "instagram" else "id", ""))
        if not uid.isdecimal() or not isinstance(profile.get("username"), str):
            raise MetaError()
        if profile["username"].lower() != self.config.username.lower() or (
            expected_id and uid != expected_id
        ):
            raise MetaError("wrong_account")
        return uid

    def long_token(self, short=None, previous=None):
        p = self.provider
        if previous:
            url = p.graph + "/refresh_access_token"
            params = {"grant_type": p.grant + "_refresh_token", "access_token": previous["token"]}
        else:
            url = p.graph + "/access_token"
            params = {
                "grant_type": p.grant + "_exchange_token",
                "access_token": short,
                "client_secret": self.config.app_secret,
            }
        data = self.request("GET", url, params=params)
        token = data.get("access_token")
        lifetime = data.get("expires_in")
        if (
            not isinstance(token, str)
            or not token.isascii()
            or not token.isprintable()
            or not token
            or type(lifetime) is not int
            or not 0 < lifetime <= DAY * 61
        ):
            raise MetaError()
        now = int(self.now())
        return {
            "token": token,
            "issued": now,
            "expires": now + lifetime,
            "granted": previous["granted"] if previous else now,
        }

    def finish(self, nonce, cookie, code):
        if (
            not self.pending
            or self.now() >= self.pending[2]
            or not all(
                isinstance(x, str) and x.isascii() and secrets.compare_digest(x, y)
                for x, y in zip((nonce, cookie), self.pending[:2])
            )
        ):
            raise Stop("This connection request is missing, expired or mismatched.")
        self.pending = None
        if not code or not code.isascii() or len(code) > 4096:
            raise Stop("Consent was not completed.")
        if self.state.hold(self.config.site):
            raise Stop("Security hold in effect.")
        c = self.config
        params = {
            "client_id": c.app_id,
            "client_secret": c.app_secret,
            "grant_type": "authorization_code",
            "redirect_uri": c.callback,
            "code": code,
        }
        result = self.request(
            "POST", self.provider.exchange, files={k: (None, v) for k, v in params.items()}
        )
        if "data" in result:
            if (
                c.site != "instagram"
                or not isinstance(result["data"], list)
                or len(result["data"]) != 1
            ):
                raise MetaError()
            result = result["data"][0]
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("access_token"), str)
            or not result["access_token"]
        ):
            raise MetaError()
        if "permissions" in result and self.provider.scope not in str(result["permissions"]).split(
            ","
        ):
            raise MetaError()
        existing = self.vault.get(c)
        entry = self.long_token(short=result["access_token"])
        entry["uid"] = self.verify(entry["token"], existing["uid"] if existing else None)
        self.vault.put(c, entry)
        return self.state.record(c.site, "connected", "meta")

    def health(self, renew=False):
        c = self.config
        try:
            entry = self.vault.get(c)
            now = int(self.now())
            if not entry:
                status = "unset"
            elif now >= entry["expires"]:
                status = "expired"
            elif self.state.hold(c.site):
                status = self.state.hold(c.site)
            else:
                due = entry["expires"] - now <= 7 * DAY and now - entry["issued"] >= DAY
                fresh = self.long_token(previous=entry) if renew and due else None
                self.verify((fresh or entry)["token"], entry["uid"])
                if fresh:
                    fresh["uid"] = entry["uid"]
                    self.vault.put(c, fresh)
                status = "renewed" if fresh else "refresh" if due else "connected"
                if c.site == "threads" and now - entry["granted"] >= 83 * DAY:
                    status = "grant_due"
        except MetaError as exc:
            status = exc.state
        return self.state.record(c.site, status, "meta")
