"""Read-only recovery check for a separate OpenAI Agents API application."""

import os

from creator_access.hosted import client_from_env
from creator_access.state import SITES


def classify(session):
    if not isinstance(session, dict):
        return "unknown"
    actions = session.get("required_actions")
    if not isinstance(actions, list):
        return "unknown"
    for action in actions:
        if not isinstance(action, dict) or not isinstance(action.get("request", {}), dict):
            return "unknown"
        if (
            action.get("type") == "computer_use_approval_request"
            and action.get("request", {}).get("type") == "browser_authentication"
        ):
            return "secure sign-in requested; verify current request in app"
    if actions:
        return "other approval pending"
    return "no pending request; verify account in browser before continuing"


def check(session_ids, retrieve):
    report = {}
    for site in SITES:
        sid = session_ids.get(site)
        if not sid:
            report[site] = "no API session configured"
            continue
        for attempt in range(2):
            try:
                session = retrieve(sid)
                report[site] = classify(session) if session.get("id") == sid else "unknown"
                break
            except Exception as exc:  # noqa: BLE001 - omit the body of upstream errors
                status = getattr(exc, "status_code", None)
                if status == 404:
                    report[site] = "API session unavailable; website state unknown"
                    break
                if status in (401, 403):
                    report[site] = "API access denied; website state unknown"
                    break
                report[site] = "session lookup failed; website state unknown"
                if status is not None and status < 500:
                    break
    return report


def main():
    import sys

    if sys.argv[1:] != ["--live"]:
        print("Offline. Use python -m creator_access report for the new status check.")
        return
    ids = {s: os.getenv(s.upper() + "_SESSION_ID") for s in SITES}
    client = client_from_env() if any(ids.values()) else None
    if not client:
        print("No legacy credentials or sessions. Run python -m creator_access report.")
        return
    with client:

        def retrieve(sid):
            return client.beta.agents.sessions.retrieve(sid).model_dump(mode="json")

        for site, state in check(ids, retrieve).items():
            print(site, state)


if __name__ == "__main__":
    main()
