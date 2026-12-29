"""An attended, local-only operator path for OpenAI's dedicated approval events."""

from __future__ import annotations

import getpass
import sys
import time
import warnings

from .hosted import requires
from .state import SITES, Stop


def label(value):
    # Render untrusted form labels as quoted data, without terminal commands or bidi controls.
    return ascii(str(value)[:140])


def unique(items):
    if not isinstance(items, list) or not all(
        isinstance(x, dict) and isinstance(x.get("id"), str) and 0 < len(x["id"]) <= 200
        for x in items
    ):
        raise Stop("Invalid request.")
    result = {x["id"]: x for x in items}
    if len(items) != len(result):
        raise Stop("Duplicate form IDs.")
    return result


def mask(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def decide(request, site, signin, ask, secret):
    """Only an operator can approve. Blank answers cancel."""
    kind = request["type"]
    if kind == "browser_origin_access":
        origin = request.get("origin")
        decision = "deny"
        if origin in SITES[site]:
            approval = ask(
                f"Allow {origin} in this session? Reason {label(request.get('reason'))}. Type allow to approve. "
            )
            decision = "approve" if approval == "allow" else "deny"
        return {"type": kind, "decision": decision}
    if kind != "browser_authentication":
        raise Stop("This type of request cannot be answered here.")
    cancel = {"type": kind, "action": "cancel"}
    origin = request.get("credential_origin")
    if not signin or origin not in SITES[site]:
        return cancel
    if (
        ask(
            f"Sign in on {origin}? Reason {label(request.get('reason'))}. Type continue to proceed. "
        )
        != "continue"
    ):
        return cancel
    fields = unique(request.get("fields", []))
    choices = unique(request.get("options", []))
    reply = {"type": kind, "action": "submit", "fields": []}
    active = list(fields)
    if choices:
        menu = "  ".join(
            f"{i}. {label(o.get('label'))}" for i, o in enumerate(choices.values(), 1)
        )
        selection = ask(menu + "  Method number, blank cancels. ")
        if selection not in [str(i) for i in range(1, len(choices) + 1)]:
            return cancel
        option = list(choices.values())[int(selection) - 1]
        active = option.get("field_ids")
        reply["selected_option"] = option["id"]
    if (
        not isinstance(active, list)
        or len(active) > 6
        or not all(isinstance(k, str) and k in fields for k in active)
        or len(set(active)) != len(active)
        or (not active and not choices)
    ):
        return cancel
    for ident in active:
        field = fields[ident]
        if field.get("type") not in {
            "email",
            "username",
            "text",
            "password",
            "verification_code",
            "otp",
            "one_time_code",
            "tel",
            "number",
            "phone",
            "code",
        }:
            return cancel
        value = secret(
            f"{origin} · {label(field['type'])} · {label(field.get('label'))} (hidden) "
        )
        if not value and field.get("required", True):
            return cancel
        if len(value.encode("utf-8")) > 4096:
            return cancel
        if value:
            reply["fields"].append({"field_id": ident, "value": value})
    if active and not reply["fields"]:
        return cancel
    return reply


def review(browser, site, ask=input, secret=mask, now=time.monotonic):
    """No UI while unattended. Check current action both before and after input."""
    if secret is mask and not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        raise Stop("Use a private interactive terminal on your own device.")
    if browser.state.hold(site):
        raise Stop("Resolve account warning before approval.")
    state = browser.check(site)
    if state not in ("approval", "login", "verification", "review"):
        raise Stop("No current site approval. Check the report.")
    row = browser.state.session(site)
    if not row or not row["pending"] or not row["turn"]:
        raise Stop("The app cannot verify the current task.")
    start = now()
    obj = browser.current(site)
    actions = obj.get("required_actions", [])
    if len(actions) != 1 or obj.get("status") != "requires_action":
        raise Stop("Request changed. Refresh before proceeding.")
    action = actions[0]
    rid = action.get("request_id")
    if (
        not rid
        or rid == row["last_decision"]
        or action.get("turn_id") != row["turn"]
        or action.get("type") != "computer_use_approval_request"
    ):
        raise Stop("Stale, previously answered or unrelated approval.")
    request = action["request"]
    if requires(obj, site) == "review" and (
        ask("Unknown destination or request. Type cancel to dismiss this request. ") != "cancel"
    ):
        raise Stop("Left request untouched.")
    reply = decide(request, site, row["pending"].startswith("signin_"), ask, secret)
    try:
        fresh = browser.current(site)
        if (
            fresh.get("status") != "requires_action"
            or fresh.get("required_actions") != [action]
            or now() - start >= 285
        ):
            raise Stop("Approval changed or timed out. No input was sent. Request a fresh check.")
        browser.state.update(site, last_decision=rid)
        event = {
            "type": "agent.session.input.computer_use_approval_request_result",
            "request_id": rid,
            "response": reply,
        }
        try:
            browser.api.events.create(row["sid"], events=[event])
        except Exception:  # noqa: BLE001 - no credential details in errors
            # No resubmission. Any values are discarded even on ambiguous outcomes.
            browser.state.record(site, "uncertain")
            raise Stop(
                "No confirmed receipt. Refresh session status before any new sign-in."
            ) from None
    finally:
        reply.clear()
    return browser.check(site)
