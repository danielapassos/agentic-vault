"""Secret-free snapshots. A report never launches a browser or an API request."""

from __future__ import annotations

import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from .state import LABELS, SITES, STATES

PACIFIC = ZoneInfo("America/Los_Angeles")
NEXT = {
    "startup": "Reconnect the browser tool. The site login is still unknown.",
    "unlinked": "Authorize basic profile access through Meta when ready.",
    "unset": "Connect a session first.",
    "no_key": "Check the OpenAI project configuration.",
    "api_denied": "Check OpenAI project permissions.",
    "missing": "Confirm this session still exists before replacing it.",
    "unreachable": "Retry the same session lookup.",
    "limited": "Let the rate limit reset.",
    "running": "Check this turn again.",
    "browser_failed": "Review the failed turn before another check.",
    "approval": "Review the website in a private terminal.",
    "login": "Review the current sign-in prompt privately.",
    "verification": "Complete the current verification yourself.",
    "blocked": "Review account alerts directly on the platform.",
    "review": "Verify the session and destination privately.",
    "budget": "Check the spending cap before continuing.",
    "idle": "Start a fresh check for website status.",
    "unknown": "Verify directly before taking any action.",
    "observed": "Check the account identity before engaging.",
    "signed_out": "Start an attended sign-in.",
    "uncertain": "Reconcile the last operation. Do not resend.",
    "recycled": "Inspect the replacement environment before reconnecting.",
    "cancelled": "Start a new check only when ready.",
    "expired": "Reconnect through Meta consent.",
    "connected": "No API action needed.",
    "refresh": "Run the authorized renewal check.",
    "renewed": "No API action needed.",
    "wrong_account": "Verify the intended account before reconnecting.",
    "meta_error": "Check Meta access and try a read later.",
    "grant_due": "Check Threads permissions if the profile is private.",
}


def stamp(ts):
    return datetime.fromtimestamp(ts, PACIFIC).strftime("%b %-d, %Y · %-I:%M %p %Z")


def summary(state, now=None):
    now = int(time.time() if now is None else now)
    result = {"as_of": stamp(now), "platforms": {}}
    for site in SITES:
        data = {"hold": state.hold(site), "unresolved": state.outstanding(site)}
        ui = state.last_ui(site)
        data["last_browser_evidence"] = (
            {"state": ui["state"], "time": stamp(ui["at"])} if ui else None
        )
        for channel in ["cloud", "browser", "meta"]:
            if channel == "meta" and site == "tiktok":
                continue
            rows = state.latest(site, channel)
            data[channel] = None
            if rows:
                verdict = rows[0]["state"]
                if channel == "meta" and verdict == "unset":
                    verdict = "unlinked"
                data[channel] = {
                    "state": verdict,
                    "time": stamp(rows[0]["at"]),
                    "stale": not 0 <= now - rows[0]["at"] < 86400,
                    "previous": (
                        "unlinked"
                        if channel == "meta" and rows[1]["state"] == "unset"
                        else rows[1]["state"]
                    )
                    if len(rows) > 1
                    else None,
                    "next": NEXT[verdict],
                }
        result["platforms"][site] = data
    return result


def render(data, as_json=False):
    if as_json:
        return json.dumps(data, indent=2)
    lines = [
        "Creator access · " + data["as_of"],
        "Last recorded observations only. No social actions.",
    ]
    for site, d in data["platforms"].items():
        lines.extend(["", LABELS[site]])
        if d["hold"]:
            lines.append("  HOLD · " + NEXT[d["hold"]])
        if d["unresolved"]:
            lines.append(f"  {d['unresolved']} unresolved operations. Reconcile before retrying.")
        for key, name in [
            ("cloud", "ChatGPT cloud"),
            ("browser", "Agents browser"),
            ("meta", "Meta API"),
        ]:
            if key not in d:
                continue
            row = d[key]
            if not row:
                lines.append("  " + name + " · Not checked")
                continue
            change = (
                ""
                if not row["previous"] or row["previous"] == row["state"]
                else "  (was " + STATES[row["previous"]] + ")"
            )
            status = "Stale · " if row["stale"] else ""
            lines.append(f"  {name} · {status}{STATES[row['state']]}{change} · {row['time']}")
            if key == "browser" and row["state"] == "idle" and d["last_browser_evidence"]:
                obs = d["last_browser_evidence"]
                lines.append(
                    "    Previous evidence · " + STATES[obs["state"]] + " · " + obs["time"]
                )
            if not d["hold"]:
                lines.append(
                    "    "
                    + (
                        "Check again before relying on this result."
                        if row["stale"]
                        else row["next"]
                    )
                )
    return "\n".join(lines)


def brief(db, source="cloud", now=None):
    """Combine related issues without leaking account identifiers or replaying login forms."""
    now = int(time.time() if now is None else now)
    names = {"cloud": "ChatGPT cloud browser", "browser": "Agents API browser"}
    groups = {}

    def note(message, site):
        groups.setdefault(message, []).append(LABELS[site])

    for site in SITES:
        if db.outstanding(site):
            note("Verify uncertain actions on the platform before any retry.", site)
        if db.hold(site):
            note("Keep this account paused until its security warning is resolved.", site)
            continue
        rows = db.latest(site, source)
        if not rows or now < rows[0]["at"] or now - rows[0]["at"] >= 86400:
            note("Get a fresh read-only sign-in check.", site)
            continue
        status = rows[0]["state"]
        age = now - rows[0]["at"]
        if status == "startup":
            note("Check the browser connection first. Login status is unknown.", site)
        elif status in ("verification", "login"):
            if source == "browser" and age >= 300:
                note(
                    "Check for a new verification request privately. Ignore the old prompt.", site
                )
            else:
                note(
                    "Pause this site. Review the current verification privately when available.",
                    site,
                )
        elif status == "signed_out":
            note("Pause this site until you sign in privately.", site)
        elif status == "observed":
            if age >= 3600:
                note("Recheck account controls before the next run.", site)
        else:
            note(NEXT[status], site)
    result = [names[source] + " · " + stamp(now)]
    result.extend(", ".join(sites) + " — " + message for message, sites in groups.items())
    if not groups:
        result.append(
            "Signed-in controls were observed recently. Verify the account before acting."
        )
    return "\n".join(result), bool(groups)
