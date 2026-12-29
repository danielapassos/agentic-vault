"""One always-available, idle-by-default host for one operator and one platform.

The local Unix socket only accepts pair, status, reconcile and stop. The private Site
delivers a one-use grant. No command takes website credentials or a login URL
from the network. The service never creates or replaces a browser.
"""

from __future__ import annotations

import argparse
import fcntl
import os
import re
import signal
import socket
import stat
import sys
import time
from contextlib import contextmanager, suppress
from pathlib import Path

from .autofill import drive
from .device import INTERVAL, emit, identity_file, link_loop, probe
from .hosted import Browser, client_for_key, requires
from .relay import RESULTS, TASKS, Recipient, Relay, read_credential
from .safety import check_settings
from .state import SITES, State, Stop, private_dir

POLL_SECONDS = 10


def result_for(state):
    if state in RESULTS:
        return state
    if state in {"missing", "limited", "api_denied", "browser_failed", "no_key"}:
        return "unreachable"
    return "review"


class Host:
    def __init__(self, browser, relay, site, origin, task, *, allow_code=False, owner_code=False):
        if (
            origin not in SITES.get(site, ())
            or task not in TASKS
            or type(owner_code) is not bool
            or (owner_code and allow_code)
            or (task == "threads_reader" and site != "threads")
        ):
            raise Stop("Use the exact origin, platform and task.")
        self.browser = browser
        self.relay = relay
        self.site = site
        self.origin = origin
        self.task = task
        self.allow_code = allow_code
        self.owner_code = owner_code
        self.slot = None
        self.state = "idle"

    def reconcile(self):
        """Inspect the original marker only. Never submit an action or clear a hold."""
        if self.slot:
            raise Stop("A paired slot is in use.")
        with self.browser.state.lock(self.site):
            previous = self.browser.check(self.site)
            if self.browser.state.hold(self.site):
                previous = "blocked"
            elif self.browser.state.outstanding(self.site):
                previous = "uncertain"
            self.state = previous if previous in {"idle", "running"} else result_for(previous)
        return self.state

    def pair(self):
        """Prepare a public key after local control or an opted-in signed link request."""
        if self.slot:
            raise Stop("An approval is already waiting. Check its status or stop it first.")
        b, site = self.browser, self.site
        b.require_api()
        with b.state.lock(site):
            row = b.state.session(site)
            if not row or row["sid"].startswith("create_"):
                raise Stop("A confirmed, budgeted browser is required.")
            if b.state.hold(site) or b.state.outstanding(site):
                raise Stop("Resolve the hold or uncertain submission before pairing.")
            if row["pending"]:
                # Recover the original marker by reading only. Never start another
                # check as part of this recovery command.
                self.state = result_for(b.check(site))
                raise Stop("Prior turn found. Review its status before pairing again.")
            if requires(b.current(site), site) != "idle":
                raise Stop("The original browser needs private review.")
            row = b.state.session(site)
            t = b.latest_turn(row["sid"])
            if t and t.status not in ("completed", "cancelled", "failed"):
                raise Stop("A previous turn still needs review.")
            slot = Recipient.new(
                site,
                self.origin,
                self.task,
                row["sid"],
                row["env"],
                t.id if t else None,
                self.allow_code,
                owner_code=self.owner_code,
            )
        try:
            slot.register(self.relay)
        except BaseException:
            slot.close()
            raise
        self.slot = slot
        self.state = "waiting"
        return slot.host

    def stop(self, state="closed"):
        slot, self.slot = self.slot, None
        if slot:
            try:
                with suppress(Exception):
                    slot.request(self.relay, "close")
            finally:
                slot.close()
        self.state = state

    def execute(self, claim, *, wait=None):
        """Guard both before the turn and immediately before each form response."""
        slot = self.slot
        b, site = self.browser, self.site
        grant = slot.accept(claim)
        receipt = {"run": claim["run"], "lease": claim["lease"]}

        def guard():
            slot.valid()
            grant.valid()
            if slot.request(self.relay, "guard", **receipt) != {"authorized": True}:
                raise Stop("Authorization unavailable.")
            grant.bind(b, site)

        def owner_exchange(checked, remaining):
            def send(op, **data):
                slot.valid()
                grant.bind(b, site)
                return slot.request(self.relay, op, **receipt, **data)

            return slot.channel.exchange(send, checked, wait or time.sleep, remaining)

        def before_start(baseline):
            if slot.baseline != baseline:
                raise Stop("The browser was used while the approval was waiting.")
            guard()

        try:
            with b.state.lock(site):
                row = grant.bind(b, site)
                if row["pending"]:
                    return "changed"
                # The check recovers one lost read on the pinned session. A
                # missing session or recycled environment needs human review.
                previous = b.check(site)
                if previous != "idle":
                    return result_for(previous)
                guard()
                state = b.begin(site, signin=True, origin=grant.origin, before_start=before_start)
                if state != "running":
                    return result_for(state)
                grant.marker = b.state.session(site)["pending"]
                return result_for(drive(
                    b, site, grant, wait=wait, guard=guard,
                    exchange=owner_exchange if slot.channel else None,
                ))
        except Exception:  # noqa: BLE001 - redact all untrusted response data
            # Never put provider text, identifiers or secret values in the result.
            if b.state.outstanding(site):
                return "uncertain"
            if b.state.hold(site):
                return "blocked"
            return "review"
        finally:
            grant.close()
            if slot.channel:
                slot.channel.close()

    def tick(self, *, wait=None):
        """Poll once. Even a lost claim response closes the slot permanently."""
        slot = self.slot
        if not slot:
            return self.state
        try:
            slot.valid()
            reply = slot.request(self.relay, "poll")
            if reply in ({"state": "waiting"}, {"state": "armed"}):
                if self.state == "armed" and reply["state"] != "armed":
                    raise Stop("Invalid transition.")
                self.state = reply["state"]
                return self.state
            if reply == {"state": "closed"}:
                self.stop()
                return self.state
            if reply.get("state") != "claimed":
                raise Stop("Unknown delivery state.")
            self.state = "running"
            outcome = self.execute(reply, wait=wait)
            if slot.request(
                self.relay, "finish", run=reply["run"], lease=reply["lease"], result=outcome
            ) != {"finished": True}:
                raise Stop("Completion unconfirmed.")
            slot.close()
            self.slot = None
            self.state = outcome
        except Exception:  # noqa: BLE001 - redact all untrusted response data
            self.stop("interrupted")
        return self.state


def channel(root, site):
    if site not in SITES:
        raise Stop("Unsupported profile.")
    return root / (site + ".sock")


@contextmanager
def service_lock(root, site):
    """Never run setup-only and browser services on the same platform at once."""
    channel(root, site)
    fd = os.open(root / (site + ".service-lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop("A service already owns this profile.") from None
        yield


@contextmanager
def listen(root, site):
    """One owner-only Unix control socket per profile. No TCP listener."""
    path = channel(root, site)
    with service_lock(root, site):
        if os.path.lexists(path):
            meta = path.lstat()
            if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != os.getuid():
                raise Stop("A different file occupies the control path.")
            path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            try:
                path.chmod(0o600)
                listener.listen(4)
                yield listener
            finally:
                path.unlink(missing_ok=True)


def control(host, command):
    """Only return a fixed state or the public key fingerprint to the local owner."""
    if command == b"pair":
        return host.pair()
    if command == b"reconcile":
        return host.reconcile()
    if command == b"stop":
        host.stop()
        return "closed"
    if command == b"status":
        if host.state == "waiting" and host.slot:
            return host.slot.host
        return host.state
    raise Stop("Invalid command.")


def exchange(conn, host):
    with conn:
        conn.settimeout(2)
        try:
            command = conn.recv(16)
            result = control(host, command)
        except Exception:  # noqa: BLE001 - redact all untrusted response data
            # Do not echo exception strings or instructions from upstream.
            result = "refused"
        with suppress(OSError):
            conn.sendall(result.encode("ascii"))


def serve(host, listener, device=None):
    next_poll = next_ping = 0
    try:
        while True:
            if host.slot and time.monotonic() >= next_poll:
                host.tick()
                next_poll = time.monotonic() + POLL_SECONDS
                if not host.slot:
                    next_ping = 0
            if device and time.monotonic() >= next_ping:
                with suppress(Stop):
                    emit(device, host.relay, host)
                next_ping = time.monotonic() + INTERVAL
            deadlines = []
            if host.slot:
                deadlines.append(next_poll)
            if device:
                deadlines.append(next_ping)
            listener.settimeout(
                max(0.05, min(deadlines) - time.monotonic()) if deadlines else None
            )
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            exchange(conn, host)
            # Only scheduled pings can obtain a new prepare request.
    finally:
        host.stop()
        if device:
            with suppress(Exception):
                device.send(host.relay, "offline")


def local_command(root, site, command):
    if command == "pair" and not sys.stdout.isatty():
        raise Stop("Use your private terminal for pairing.")
    path = channel(root, site)
    meta = path.lstat()
    if (
        command not in ("status", "pair", "stop", "reconcile")
        or not stat.S_ISSOCK(meta.st_mode)
        or meta.st_uid != os.getuid()
        or meta.st_mode & 0o077
    ):
        raise Stop("Private host not available.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(90 if command in ("pair", "reconcile") else 5)
        sock.connect(str(path))
        sock.sendall(command.encode("ascii"))
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as inp:
            value = inp.read(65).decode("ascii")
    if re.fullmatch("[a-f0-9]{24}", value):
        if not sys.stdout.isatty():
            raise Stop("View the fingerprint only in your private terminal.")
        return "Pair within 15 minutes · " + "-".join(value[i : i + 4] for i in range(0, 24, 4))
    if value not in RESULTS | {"armed", "waiting", "idle", "interrupted", "closed", "running"}:
        raise Stop(
            "Request refused. Check status, your session, permissions and the private Site connection."
        )
    return "Host · " + value


def options(argv):
    p = argparse.ArgumentParser(prog="creator-standby", description=__doc__)
    p.add_argument("--state-dir", type=Path)
    sub = p.add_subparsers(dest="action", required=True)
    for name in (
        "status",
        "pair",
        "stop",
        "reconcile",
        "doctor",
        "host-id",
        "link-only",
        "check-link",
        "check-site",
        "provision",
        "serve",
    ):
        cmd = sub.add_parser(name)
        if name not in ("check-site", "check-link"):
            cmd.add_argument("site", choices=SITES)
        if name in ("doctor", "check-site", "check-link", "link-only", "provision", "serve"):
            cmd.add_argument(
                "--credentials",
                type=Path,
                help="Directory containing private files openai-key and site-token. Defaults to systemd's credentials directory.",
            )
        if name in ("check-site", "check-link", "link-only", "provision", "serve"):
            cmd.add_argument(
                "--site-system-network",
                action="store_true",
                help="Trust this host’s HTTPS proxy and certificate settings for the fixed private Site only. API traffic stays direct.",
            )
            cmd.add_argument(
                "--live", action="store_true", required=True, help="Permit provider calls"
            )
        if name in ("provision", "serve"):
            cmd.add_argument(
                "--accept-costs",
                action="store_true",
                required=True,
                help="Operator agrees to billable API use",
            )
        if name == "provision":
            cmd.add_argument("--limit-cents", type=int, required=True)
        if name in ("serve", "link-only", "host-id"):
            cmd.add_argument("--task", choices=TASKS, required=True)
        if name == "serve":
            cmd.add_argument(
                "--linked",
                action="store_true",
                help="Let the owner request a pairing key on the private Site. No implicit login.",
            )
            cmd.add_argument(
                "--apex", action="store_true", help="Use the exact native origin without www"
            )
            codes = cmd.add_mutually_exclusive_group()
            codes.add_argument(
                "--owner-code",
                action="store_true",
                help="Permit one encrypted code from the unlocked owner's Vault, never a setup key",
            )
            codes.add_argument(
                "--allow-code",
                action="store_true",
                help="Allow an extra, explicit Vault authenticator-key approval",
            )
    return p.parse_args(argv)


def credential_root(directory):
    path = directory or os.environ.get("CREDENTIALS_DIRECTORY")
    if not path:
        raise Stop("A private service credential directory is required.")
    root = Path(path)
    if (
        not root.is_absolute()
        or root.is_symlink()
        or not root.is_dir()
        or root.stat().st_mode & 0o077
        or root.stat().st_uid != os.getuid()
    ):
        raise Stop("Use an absolute private credential directory.")
    return root


def service_token(directory):
    token = read_credential(credential_root(directory) / "site-token")
    if token.startswith("sk-"):
        raise Stop("Wrong Site credential type.")
    return token


def credentials(directory):
    api = read_credential(credential_root(directory) / "openai-key")
    site = service_token(directory)
    if not api.startswith("sk-") or api == site:
        raise Stop("Check the service credential file types.")
    return api, site


def check_site(token, *, site_system_network=False):
    relay = Relay(token, site_system_network=site_system_network)
    try:
        data = relay.post({"op": "ready"})
        if data != {"protocol": "creator-standby/v1", "store": "available", "runCreated": False}:
            raise Stop("Hosted-check store unavailable.")
    finally:
        relay.close()


def run(args):
    root = private_dir(args.state_dir)
    if args.action in ("pair", "status", "stop", "reconcile"):
        print(local_command(root, args.site, args.action))
        return 0
    check_settings()
    if args.action == "host-id":
        if not sys.stdout.isatty():
            raise Stop("Use a private terminal for the host ID.")
        print(identity_file(root, args.site, args.task).display)
        return 0
    if args.action in ("check-link", "link-only") and args.live:
        # Only the Site token is needed. No browser or social login.
        relay = Relay(
            service_token(args.credentials), site_system_network=args.site_system_network
        )
        try:
            probe(relay)
            if args.action == "check-link":
                print(
                    "Private Site verified the host signature. No registration, browser or login."
                )
            else:
                with service_lock(root, args.site):
                    device = identity_file(root, args.site, args.task, create=True)
                    if sys.stdout.isatty():
                        print(device.display, flush=True)
                    link_loop(device, relay)
        finally:
            relay.close()
        return 0
    if args.action == "check-site" and args.live:
        check_site(service_token(args.credentials), site_system_network=args.site_system_network)
        print("Private Site reachable. No browser, login or task was started.")
        return 0
    if args.action == "doctor":
        ready = False
        try:
            credentials(args.credentials)
            ready = True
        except Stop:
            pass
        state = State(root)
        try:
            row = state.session(args.site)
            bound = bool(
                row
                and row["env"]
                and not row["pending"]
                and not state.hold(args.site)
                and not state.outstanding(args.site)
            )
        finally:
            state.close()
        print(
            "Offline only. Files",
            "present" if ready else "missing or invalid",
            "· session checkpoint",
            "present" if bound else "needs setup or review",
        )
        return 0 if ready and bound else 2
    if args.action not in ("provision", "serve") or not args.live or not args.accept_costs:
        raise Stop("Live use and cost approval are required.")
    key, token = credentials(args.credentials)
    if args.action == "provision":
        check_site(token, site_system_network=args.site_system_network)
    state = State(root)
    try:
        with client_for_key(key) as client:
            browser = Browser(state, client)
            if args.action == "provision":
                with state.lock(args.site):
                    browser.new(args.site, args.limit_cents)
                print("Browser created. No login attempted.")
                return 0
            relay = Relay(token, site_system_network=args.site_system_network)
            try:
                host = Host(
                    browser,
                    relay,
                    args.site,
                    SITES[args.site][int(args.apex)],
                    args.task,
                    allow_code=args.allow_code,
                    owner_code=args.owner_code,
                )
                with listen(root, args.site) as listener:
                    device = None
                    if args.linked:
                        probe(relay)
                        device = identity_file(root, args.site, args.task, create=True)
                    serve(host, listener, device)
            finally:
                relay.close()
    finally:
        state.close()
    return 0


def shutdown(*_):
    raise KeyboardInterrupt


def main(argv=None):
    args = options(argv)
    os.umask(0o077)
    signal.signal(signal.SIGTERM, shutdown)
    try:
        return run(args)
    except KeyboardInterrupt:
        return 130
    except TimeoutError:
        print(
            "Host busy or unreachable. Check the original run in Agent access. Do not retry.",
            file=sys.stderr,
        )
    except Exception:  # noqa: BLE001 - redact all untrusted response data
        print(
            "Service unavailable. Use doctor and check the original browser and host privately. No retry.",
            file=sys.stderr,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
