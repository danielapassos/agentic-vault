"""Single pass for a caller's existing tasks. Never schedules jobs or approves access."""

from __future__ import annotations

import os
import time

from .hosted import reason
from .meta import Config, Meta, MetaError, SealedStore
from .state import ID, SITES, Stop


def check_meta(db, site, renew):
    if not any(
        os.getenv(site.upper() + "_" + name)
        for name in ("APP_ID", "APP_SECRET", "REDIRECT_URI", "USERNAME")
    ):
        return db.record(site, "unlinked", "meta")
    config = Config.load(site)
    vault = SealedStore(db, os.getenv("CREATOR_TOKEN_KEY"))
    api = Meta(config, db, vault)
    try:
        return api.health(renew)
    finally:
        api.http.close()


def claim_window(db, site, key):
    """A caller's stable run ID protects against repeated checks after a restart."""
    with db.db:
        db.db.execute(
            "CREATE TABLE IF NOT EXISTS rounds(site TEXT,run_id TEXT,at INTEGER, PRIMARY KEY(site,run_id))"
        )
        return (
            db.db.execute(
                "INSERT OR IGNORE INTO rounds VALUES(?,?,?)", (site, key, int(time.time()))
            ).rowcount
            == 1
        )


def run_round(browser, run_id=None, renew=False, check_api=check_meta):
    if run_id is not None and not ID.fullmatch(run_id):
        raise Stop("Use a stable opaque run ID.")
    db = browser.state
    issues = []
    for site in SITES:
        try:
            with db.lock(site):
                if site != "tiktok":
                    try:
                        status = check_api(db, site, renew)
                    except MetaError as exc:
                        status = db.record(site, exc.state, "meta")
                    except Exception:  # noqa: BLE001 - do not leak provider exceptions
                        status = db.record(site, "meta_error", "meta")
                    if status not in {"connected", "renewed"}:
                        issues.append((site, "meta", status))
                try:
                    # Only an explicit run ID enables a new, potentially billable probe.
                    previous = db.session(site)
                    state = browser.check(site)
                    ui = db.last_ui(site)
                    if (
                        run_id
                        and state == "idle"
                        and previous
                        and not previous["pending"]
                        and not db.hold(site)
                        and (
                            not ui or ui["state"] not in {"signed_out", "verification", "blocked"}
                        )
                        and claim_window(db, site, run_id)
                    ):
                        state = browser.begin(site, signin=False)
                except Exception as exc:  # noqa: BLE001 - contain lookup errors per site
                    state = db.record(site, reason(exc))
                if state != "observed":
                    issues.append((site, "browser", state))
                if db.hold(site) or db.outstanding(site):
                    issues.append((site, "review", "needed"))
        except Stop:
            issues.append((site, "busy", "skipped"))
    return issues
