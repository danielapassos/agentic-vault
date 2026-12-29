"""Private local checkpoints. Never store credentials, browser text or form values."""

from __future__ import annotations

import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SITES = {
    "instagram": ("https://www.instagram.com", "https://instagram.com"),
    "threads": ("https://www.threads.com", "https://threads.com"),
    "tiktok": ("https://www.tiktok.com", "https://tiktok.com"),
}
LABELS = {"instagram": "Instagram", "threads": "Threads", "tiktok": "TikTok"}
STATES = {
    "startup": "Browser unavailable",
    "unlinked": "Meta access not configured",
    "unset": "No session configured",
    "no_key": "OpenAI key unavailable",
    "api_denied": "OpenAI API access denied",
    "missing": "Session unavailable",
    "unreachable": "Session lookup failed",
    "limited": "Rate limited",
    "running": "Check in progress",
    "browser_failed": "Browser task failed",
    "approval": "Site access approval needed",
    "login": "Sign-in requested",
    "verification": "Verification requested",
    "blocked": "Review security warning",
    "review": "Manual review needed",
    "budget": "Session spending limit reached",
    "idle": "Session idle, site unverified",
    "unknown": "Unable to verify",
    "observed": "Signed-in controls observed",
    "signed_out": "Sign-in screen observed",
    "uncertain": "Submission outcome unknown",
    "recycled": "Browser environment changed",
    "cancelled": "Check cancelled",
    "expired": "Reconnect in Meta",
    "connected": "API identity verified",
    "refresh": "Token refresh due",
    "renewed": "Token refreshed",
    "wrong_account": "Account mismatch",
    "meta_error": "Meta request failed",
    "grant_due": "Review private Threads permission",
}
ID = re.compile(r"[A-Za-z0-9_-]{1,200}")


class Stop(Exception):
    """Safe, operator-facing message with no upstream response text."""


def private_dir(path=None):
    root = Path(path or Path.home() / ".creator-access")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise Stop("Choose a private, owner-only state directory.")
    return root


class State:
    def __init__(self, root=None):
        self.root = private_dir(root)
        file = self.root / "checks.sqlite3"
        if file.is_symlink() or (
            file.exists() and (not file.is_file() or file.stat().st_nlink != 1)
        ):
            raise Stop("Unsafe state file.")
        if not file.exists():
            try:
                file.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
        self.db = sqlite3.connect(file, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS observations(
          seq INTEGER PRIMARY KEY, site TEXT, channel TEXT, at INTEGER, state TEXT);
        CREATE TABLE IF NOT EXISTS sessions(
          site TEXT PRIMARY KEY, sid TEXT UNIQUE, env TEXT, turn TEXT, pending TEXT,
          baseline TEXT, last_decision TEXT);
        CREATE TABLE IF NOT EXISTS ledger(
          site TEXT, action_id TEXT, outcome TEXT, updated INTEGER,
          PRIMARY KEY(site, action_id));
        CREATE TABLE IF NOT EXISTS observed_ui(site TEXT PRIMARY KEY, at INTEGER, state TEXT);
        CREATE TABLE IF NOT EXISTS holds(
          site TEXT PRIMARY KEY, reason TEXT);
        """)

    def close(self):
        self.db.close()

    @contextmanager
    def lock(self, site):
        # Process-level, automatically released on exit. Never wait on another sign-in.
        import fcntl

        if site not in SITES:
            raise Stop("Invalid site.")
        with (self.root / (site + ".lock")).open("a") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Stop("Another check is already running for this site.") from None
            yield

    def record(self, site, state, channel="browser", at=None):
        if site not in SITES or state not in STATES or channel not in ("browser", "meta", "cloud"):
            raise Stop("Invalid observation.")
        with self.db:
            self.db.execute(
                "INSERT INTO observations(site,channel,at,state) VALUES(?,?,?,?)",
                (site, channel, int(time.time() if at is None else at), state),
            )
            self.db.execute(
                """DELETE FROM observations WHERE site=? AND channel=?
              AND seq NOT IN (SELECT seq FROM observations WHERE site=? AND channel=?
              ORDER BY seq DESC LIMIT 90)""",
                (site, channel, site, channel),
            )
            if channel == "browser" and state in {
                "signed_out",
                "observed",
                "blocked",
                "verification",
            }:
                self.db.execute(
                    "INSERT OR REPLACE INTO observed_ui VALUES(?,?,?)",
                    (site, int(time.time() if at is None else at), state),
                )
            if state in {"blocked", "wrong_account"}:
                self.db.execute("INSERT OR REPLACE INTO holds VALUES(?,?)", (site, state))
        return state

    def last_ui(self, site):
        return self.db.execute("SELECT at,state FROM observed_ui WHERE site=?", (site,)).fetchone()

    def last_known_action(self, site):
        return [
            row[0]
            for row in self.db.execute(
                "SELECT action_id FROM ledger WHERE site=? AND outcome='uncertain' ORDER BY updated, action_id",
                (site,),
            )
        ]

    def latest(self, site, channel="browser"):
        return self.db.execute(
            "SELECT at,state FROM observations WHERE site=? AND channel=? ORDER BY seq DESC LIMIT 2",
            (site, channel),
        ).fetchall()

    def hold(self, site):
        row = self.db.execute("SELECT reason FROM holds WHERE site=?", (site,)).fetchone()
        return row[0] if row else None

    def clear_hold(self, site):
        with self.db:
            self.db.execute("DELETE FROM holds WHERE site=?", (site,))

    def session(self, site):
        return self.db.execute("SELECT * FROM sessions WHERE site=?", (site,)).fetchone()

    def bind(self, site, sid, env=None):
        if site not in SITES or not ID.fullmatch(sid):
            raise Stop("Invalid session reference.")
        with self.db:
            try:
                self.db.execute(
                    "INSERT INTO sessions(site,sid,env) VALUES(?,?,?)", (site, sid, env)
                )
            except sqlite3.IntegrityError:
                raise Stop(
                    "A binding already exists. Inspect the current session first."
                ) from None

    def update(self, site, **fields):
        if not fields or fields.keys() - {"env", "turn", "pending", "baseline", "last_decision"}:
            raise Stop("Invalid checkpoint.")
        with self.db:
            changes = ",".join(f"{k}=?" for k in fields)
            if not self.db.execute(
                f"UPDATE sessions SET {changes} WHERE site=?", (*fields.values(), site)
            ).rowcount:
                raise Stop("Session is not configured.")

    def reserve(self, site, action_id):
        """External caller must reserve a stable operation ID BEFORE any side effect.
        A crash leaves it unresolved. A second reservation never grants permission.
        """
        if site not in SITES or not ID.fullmatch(action_id):
            raise Stop("Use an opaque action ID.")
        with self.db:
            row = self.db.execute(
                """INSERT OR IGNORE INTO ledger
              SELECT ?,?,'uncertain',? WHERE NOT EXISTS (SELECT 1 FROM holds WHERE site=?)""",
                (site, action_id, int(time.time()), site),
            )
            return row.rowcount == 1

    def resolve(self, site, action_id, outcome):
        if outcome not in ("confirmed", "not_sent"):
            raise Stop("A definitive outcome is required.")
        with self.db:
            row = self.db.execute(
                """UPDATE ledger SET outcome=?, updated=?
              WHERE site=? AND action_id=? AND outcome='uncertain'""",
                (outcome, int(time.time()), site, action_id),
            )
            if not row.rowcount:
                raise Stop("No unresolved operation with that ID.")

    def outstanding(self, site):
        return self.db.execute(
            "SELECT count(*) FROM ledger WHERE site=? AND outcome='uncertain'", (site,)
        ).fetchone()[0]
