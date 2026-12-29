"""CLI for explicit one-shot diagnostics. No background worker or scheduler."""

from __future__ import annotations

import argparse
import os
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from .hosted import Browser, client_from_env
from .report import render, summary
from .state import SITES, STATES, State, Stop


def options():
    p = argparse.ArgumentParser(prog="creator-access", description=__doc__)
    p.add_argument(
        "--state-dir", type=Path, default=None, help="Private local checkpoint directory"
    )
    p.add_argument(
        "--live",
        action="store_true",
        help="Allow this one command to contact providers. Inference can be billable.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    def site(command, help, choices=SITES):
        parser = sub.add_parser(command, help=help)
        parser.add_argument("site", choices=choices)
        return parser

    def ack(parser, message):
        parser.add_argument("--confirm", action="store_true", required=True, help=message)

    def wait(parser):
        parser.add_argument(
            "--wait",
            type=int,
            default=0,
            choices=range(121),
            metavar="SECONDS",
            help="Poll the saved turn for 0 to 120 seconds. Stop at an approval.",
        )

    fmt = sub.add_parser("report", help="Offline status only").add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--html", action="store_true")
    brief_cmd = sub.add_parser(
        "brief", help="Group recent sign-in issues without contacting a provider"
    )
    brief_cmd.add_argument("--source", choices=("cloud", "browser"), default="cloud")
    brief_cmd.add_argument(
        "--quiet", action="store_true", help="Print nothing when no issues are recorded"
    )
    pilot = site("record-cloud", "Record a human-reviewed cloud observation", [*SITES, "all"])
    pilot.add_argument(
        "verdict",
        choices=["startup", "unknown", "signed_out", "verification", "observed", "blocked"],
    )
    pilot.add_argument("--at", help="Observation time, ISO 8601 including offset")
    site("pending", "List unresolved local operation IDs")
    sub.add_parser(
        "authenticator-demo", help="Test time-based sign-ins offline with a disposable key"
    ).add_argument("--json", action="store_true")
    sub.add_parser(
        "autofill-demo", help="Pair one fictional Studio login locally without an API key"
    )
    auto = site("autofill", "Pair and authorize one login for an existing Agents API session")
    auto.add_argument("--origin", help="Exact saved native HTTPS origin. Defaults to the www host")
    auto.add_argument(
        "--standby",
        action="store_true",
        help="Wait for one explicit signin command instead of starting a turn",
    )
    ack(auto, "Confirm the existing session, one authorized login and possible API cost")
    sub.add_parser("diagnose", help="Check installation without network requests")
    sub.add_parser(
        "check", help="Read existing hosted sessions without launching new turns"
    ).add_argument("--json", action="store_true")
    once = sub.add_parser("round", help="Check both APIs and reconcile existing sessions once")
    once.add_argument(
        "--probe-id",
        help="Explicitly allow one billable home check per idle site and stable run ID",
    )
    once.add_argument(
        "--renew", action="store_true", help="Renew eligible Meta grants if configured"
    )
    once.add_argument("--json", action="store_true")
    new = site("create", "Provision a billable hosted browser with a best-effort budget")
    new.add_argument("--limit-cents", type=int, required=True)
    ack(new, "Confirm billable use. The session budget may be exceeded")
    ack(site("cancel", "Cancel only the current tracked check"), "Confirm stopping this turn")
    ack(
        site("forget", "Release a stale local binding after manual reconciliation"),
        "I confirmed no live session remains",
    )
    site("recover", "Reconcile a missing creation response")
    for command, help in (
        ("probe", "Start a native home page check"),
        ("signin", "Start a login check for private review or a paired standby process"),
        ("status", "Check one current session"),
        ("review", "Handle one approval on a private terminal"),
    ):
        parser = site(command, help)
        wait(parser)
        if command == "signin":
            parser.add_argument("--origin", help="Exact native HTTPS origin on the approval")
    ack(
        site("retire", "Delete a finished hosted session and release its binding"),
        "Confirm loss of its browser state",
    )
    ack(
        site("clear-hold", "Clear a local hold after reviewing security alerts"),
        "I verified the warning directly",
    )
    add = site("hold", "Block new checks and approvals locally")
    add.add_argument("--reason", choices=["blocked", "wrong_account"], default="blocked")
    oauth = site("connect", "Start one private Meta consent callback", ("instagram", "threads"))
    oauth.add_argument("--cert", required=True)
    oauth.add_argument("--key-file", required=True)
    site("meta", "Verify one Meta API account", ("instagram", "threads")).add_argument(
        "--renew", action="store_true", help="Refresh only an eligible token due within seven days"
    )
    reserve = site("reserve", "Record an opaque operation ID before an external action")
    reserve.add_argument("operation")
    resolve = site("resolve", "Mark a previously reserved operation after checking its outcome")
    resolve.add_argument("operation")
    resolve.add_argument("outcome", choices=("confirmed", "not_sent"))
    return p


def follow(b, site, seconds):
    end = time.monotonic() + seconds
    while True:
        state = b.inspect(site)
        if state != "running" or time.monotonic() >= end:
            break
        time.sleep(min(3, max(0, end - time.monotonic())))
    return b.state.record(site, state)


def diagnose():
    from importlib.metadata import version
    from importlib.util import find_spec

    print("OpenAI SDK", version("openai"))
    client = client_from_env()
    print("OpenAI key present" if client else "OpenAI key missing")
    if client:
        client.close()
    print("Meta token storage module", "installed" if find_spec("cryptography") else "missing")
    print("Token wrapping key", "present" if os.getenv("CREATOR_TOKEN_KEY") else "missing")
    for site in ("instagram", "threads"):
        missing = [
            n
            for n in ("APP_ID", "APP_SECRET", "REDIRECT_URI", "USERNAME")
            if not os.getenv(site.upper() + "_" + n)
        ]
        print(site, ("missing " + ", ".join(missing)) if missing else "variables present")
    print("Presence only. No live access has been verified.")
    return 0


def run(args):
    cmd = args.command
    if cmd == "autofill-demo":
        if args.live:
            raise Stop("Pairing exercise is offline only.")
        from .autofill import demo
        from .state import private_dir

        return demo(private_dir(args.state_dir))
    if cmd == "authenticator-demo":
        if args.live:
            raise Stop("The authenticator exercise is offline only.")
        from .authenticator_demo import run as run_demo

        return run_demo(args.json)
    offline = {
        "diagnose",
        "brief",
        "report",
        "record-cloud",
        "pending",
        "hold",
        "clear-hold",
        "reserve",
        "resolve",
    }
    if cmd not in offline and not args.live:
        raise Stop("Offline by default. No provider call sent. Use report to view local status.")
    if cmd not in offline or cmd == "diagnose":
        from .safety import check_settings

        check_settings()
    if cmd == "diagnose":
        return diagnose()
    with ExitStack() as close:
        db = State(args.state_dir)
        close.callback(db.close)
        if cmd == "brief":
            from .report import brief

            message, issues = brief(db, args.source)
            if issues or not args.quiet:
                print(message)
            return 2 if issues else 0
        if cmd == "report":
            if args.html:
                from .html import dashboard

                print(dashboard(summary(db)))
            else:
                print(render(summary(db), args.json))
            return 0
        if cmd == "record-cloud":
            from datetime import datetime

            if args.site == "all" and args.verdict not in ("startup", "unknown"):
                raise Stop("Account observations must be specific to one platform.")
            at = int(time.time())
            if args.at:
                value = datetime.fromisoformat(args.at)
                if value.tzinfo is None or value.timestamp() > time.time() + 5:
                    raise Stop("Specify the original time with an offset, no later than now.")
                at = int(value.timestamp())
            for site in SITES if args.site == "all" else (args.site,):
                with db.lock(site):
                    prior = db.latest(site, "cloud")
                    if prior and prior[0]["at"] >= at:
                        continue
                    db.record(site, args.verdict, "cloud", at)
            print("Cloud observations recorded. No hosted session was changed.")
            return 0
        if cmd in ("check", "round"):
            client = client_from_env()
            if client:
                close.callback(client.close)
            b = Browser(db, client)
            if cmd == "round":
                from .rounds import run_round

                issues = run_round(b, args.probe_id, args.renew)
                data = summary(db)
                data["issues"] = issues
                print(render(data, args.json))
                if not args.json:
                    for site, key, _ in issues:
                        if key == "busy":
                            print(site, "was busy. Prior observations retained.", file=sys.stderr)
                return 2 if issues else 0
            needs = False
            for site in SITES:
                try:
                    with db.lock(site):
                        result = b.check(site)
                        needs |= (
                            result != "observed"
                            or bool(db.hold(site))
                            or bool(db.outstanding(site))
                        )
                except Stop:
                    needs = True
                    print("Skipped busy site", site, file=sys.stderr)
            print(render(summary(db), args.json))
            return 2 if needs else 0
        site = args.site
        if cmd == "autofill":
            from .autofill import run_approved

            client = client_from_env()
            if client:
                close.callback(client.close)
            result = run_approved(
                Browser(db, client), site, args.origin or SITES[site][0], args.standby
            )
            print(site, STATES[result])
            return 0 if result == "observed" else 2
        close.enter_context(db.lock(site))
        if cmd == "pending":
            print(*db.last_known_action(site), sep="\n")
            return 0
        if cmd == "hold":
            db.record(site, args.reason)
            print("Local hold recorded.")
            return 0
        if cmd == "clear-hold":
            db.clear_hold(site)
            print("Local hold cleared. Verify sign-in separately.")
            return 0
        if cmd == "reserve":
            if not db.reserve(site, args.operation):
                raise Stop("Already reserved or on hold. Do not repeat.")
            print("Operation reserved. No external action taken.")
            return 0
        if cmd == "resolve":
            db.resolve(site, args.operation, args.outcome)
            print("Operation reconciled.")
            return 0
        if cmd in ("meta", "connect"):
            from .consent import serve
            from .meta import Config, Meta, SealedStore

            meta = Meta(Config.load(site), db, SealedStore(db, os.getenv("CREATOR_TOKEN_KEY")))
            close.callback(meta.http.close)
            if cmd == "meta":
                result = meta.health(args.renew)
            else:
                serve(meta, args.cert, args.key_file)
                result = db.latest(site, "meta")[0]["state"]
        else:
            client = client_from_env()
            if client:
                close.callback(client.close)
            b = Browser(db, client)
            if cmd == "create":
                b.new(site, args.limit_cents)
                result = db.latest(site)[0]["state"]
            elif cmd == "recover":
                b.recover_creation(site)
                result = db.latest(site)[0]["state"]
            elif cmd in ("probe", "signin"):
                result = b.begin(site, cmd == "signin", origin=getattr(args, "origin", None))
                if args.wait:
                    result = follow(b, site, args.wait)
            elif cmd == "review":
                from .handoff import review

                result = review(b, site)
                if args.wait and result == "running":
                    result = follow(b, site, args.wait)
            elif cmd == "cancel":
                result = b.cancel(site)
            elif cmd == "forget":
                row = db.session(site)
                if not row:
                    raise Stop("No session to release.")
                if not row["sid"].startswith("create_") and b.inspect(site) != "missing":
                    raise Stop(
                        "Only a missing session can be forgotten. Use retire for a live session."
                    )
                with db.db:
                    db.db.execute("DELETE FROM sessions WHERE site=?", (site,))
                    db.db.execute("DELETE FROM observed_ui WHERE site=?", (site,))
                db.record(site, "unset")
                print("Local binding released. No remote deletion requested.")
                return 0
            elif cmd == "retire":
                b.retire(site)
                print("Hosted session deleted.")
                return 0
            else:
                result = follow(b, site, args.wait)
        print(site, STATES[result])
        return (
            0
            if result in ("connected", "renewed", "observed")
            or (result == "idle" and cmd in ("create", "recover"))
            else 2
        )


def main():
    os.umask(0o077)
    try:
        return run(options().parse_args())
    except Stop as exc:
        print(str(exc), file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("Stopped. Verify pending actions before retrying.", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - redact secrets from final errors
        print("Check failed.", type(exc).__name__, "No automatic resubmission.", file=sys.stderr)
    return 1
