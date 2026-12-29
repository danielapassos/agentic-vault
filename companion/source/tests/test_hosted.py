import json

import httpx
import pytest
from openai import OpenAI

from creator_access.handoff import decide, review
from creator_access.hosted import Browser
from creator_access.state import State, Stop

SITE = "tiktok"
ORIGIN = "https://www.tiktok.com"
S = "/v1/agents/sessions"
SID = "sess_test"
TURN = "turn_123"
AUTH = {
    "type": "browser_authentication",
    "credential_origin": ORIGIN,
    "fields": [{"type": "verification_code", "label": "Code", "id": "one", "required": True}],
    "options": [],
}


def page(items):
    return {"object": "list", "data": items, "has_more": False, "first_id": None, "last_id": None}


class Transport:
    def __init__(self):
        self.session = {
            "object": "agent.session",
            "id": SID,
            "environment": {"type": "openai_hosted", "id": "environment_1"},
            "status": "idle",
            "required_actions": [],
            "metadata": {"creator_site": SITE},
        }
        self.turns = []
        self.items = []
        self.reads = 0
        self.posts = []
        self.errors = []
        self.lose = False
        self.delay = False
        self.result = None
        self.origins = []

    def require(self, request, ident="req_1"):
        self.session.update(
            status="requires_action",
            required_actions=[
                {
                    "type": "computer_use_approval_request",
                    "request_id": ident,
                    "turn_id": TURN,
                    "request": request,
                }
            ],
        )
        self.turns[0]["status"] = "waiting"

    def complete(self, value="observed"):
        self.items.insert(
            0,
            {
                "type": "computer_use_call",
                "id": "browser_call",
                "status": "completed",
                "turn_id": TURN,
            },
        )
        self.session.update(status="idle", required_actions=[])
        self.turns[0]["status"] = "completed"
        self.items.insert(
            0,
            {
                "type": "message",
                "turn_id": TURN,
                "status": "completed",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{"type": "output_text", "text": value}],
            },
        )

    def handle(self, req):
        assert req.url.host == "api.openai.com"
        assert req.headers.get("openai-beta") == "agents=v1"
        path = req.url.path
        if req.method == "GET":
            self.reads += 1
            if self.errors:
                return httpx.Response(
                    self.errors.pop(0), json={"error": {"message": "do-not-log"}}
                )
            if path == S:
                return httpx.Response(200, json=page([self.session]))
            if path == S + "/" + SID:
                return httpx.Response(200, json=self.session)
            if path == S + "/" + SID + "/turns":
                return httpx.Response(200, json=page(self.turns))
            if path == S + "/" + SID + "/turns/" + TURN + "/items":
                data = self.items[::-1] if req.url.params["order"] == "asc" else self.items
                return httpx.Response(200, json=page(data))
        if req.method == "DELETE":
            assert path == S + "/" + SID
            return httpx.Response(
                200, json={"id": SID, "object": "agent.session.deleted", "deleted": True}
            )
        if req.method == "POST":
            body = json.loads(req.content)
            self.posts.append(body)
            if path == S:
                self.session["metadata"] = body["metadata"]
                if self.lose:
                    raise httpx.ReadTimeout("offline")
                return httpx.Response(200, json=self.session)
            if path == S + "/" + SID + "/events":
                event = body["events"][0]
                if event["type"] == "agent.session.input.message":
                    assert req.headers["idempotency-key"]
                    if not self.delay:
                        self.session["status"] = "in_progress"
                        self.turns = [
                            {
                                "id": TURN,
                                "session_id": SID,
                                "subagent_id": None,
                                "status": "in_progress",
                            }
                        ]
                        self.items = [
                            dict(
                                event["input"][0], type="message", status="completed", turn_id=TURN
                            )
                        ]
                elif event["type"] == "agent.session.input.cancel":
                    self.turns[0]["status"] = "cancelled"
                    self.session.update(status="idle", required_actions=[])
                else:
                    assert (
                        event["type"] == "agent.session.input.computer_use_approval_request_result"
                    )
                    assert "turn_id" not in event
                    if not self.lose:
                        self.session.update(status="in_progress", required_actions=[])
                if self.lose:
                    raise httpx.ReadTimeout("fake sensitive payload")
                return httpx.Response(202, content=b"")
        raise AssertionError(path)


@pytest.fixture
def pair(tmp_path):
    tr = Transport()
    with OpenAI(
        api_key="offline-test",
        max_retries=0,
        base_url="https://api.openai.com/v1",
        http_client=httpx.Client(transport=httpx.MockTransport(tr.handle)),
    ) as client:
        state = State(tmp_path)
        yield Browser(state, client), tr
        state.close()


def start(pair, signin=True):
    b, t = pair
    b.new(SITE, 25)
    assert b.begin(SITE, signin) == "running"
    return b, t


def test_probe(pair):
    b, t = start(pair, False)
    assert t.posts[0]["spend_control"] == {"limit": 25}
    assert t.posts[0]["environment"]["network"]["access"] == "restricted"
    assert b.check(SITE) == "running"
    t.complete()
    assert b.check(SITE) == "observed"
    assert b.check(SITE) == "idle"
    assert b.retire(SITE) == "unset"


@pytest.mark.parametrize(
    "value,verdict",
    [
        ("observed", "observed"),
        ("signed_out", "signed_out"),
        ("hello", "unknown"),
        ("observed\nsecret", "unknown"),
        ("blocked", "blocked"),
    ],
)
def test_results(pair, value, verdict):
    b, t = start(pair)
    t.complete(value)
    assert b.check(SITE) == verdict
    if verdict == "blocked":
        with pytest.raises(Stop):
            b.begin(SITE)


def test_approval(pair, tmp_path):
    b, t = start(pair)
    t.require({"type": "browser_origin_access", "origin": ORIGIN})
    assert review(b, SITE, lambda _: "allow", lambda _: pytest.fail()) == "running"
    assert t.posts[-1]["events"][0]["response"]["decision"] == "approve"
    t.require(AUTH, "req_2")
    assert b.check(SITE) == "verification"
    assert review(b, SITE, lambda _: "continue", lambda _: "FAKE-FIXTURE") == "running"
    assert t.posts[-1]["events"][0]["response"]["fields"] == [
        {"field_id": "one", "value": "FAKE-FIXTURE"}
    ]
    for path in tmp_path.iterdir():
        assert b"FAKE-FIXTURE" not in path.read_bytes()


def test_stale(pair):
    b, t = start(pair)
    t.require(AUTH)

    def consume(_):
        t.complete("signed_out")
        return "fixture"

    with pytest.raises(Stop, match="changed"):
        review(b, SITE, lambda _: "continue", consume)
    assert len(t.posts) == 2


def test_expired(pair):
    b, t = start(pair)
    t.require(AUTH)
    with pytest.raises(Stop, match="timed out"):
        review(b, SITE, lambda _: "continue", lambda _: "fixture", iter([0, 300]).__next__)
    assert len(t.posts) == 2


def test_probe_never_signs_in(pair):
    b, t = start(pair, False)
    t.require(AUTH)
    review(b, SITE, lambda _: pytest.fail(), lambda _: pytest.fail())
    assert t.posts[-1]["events"][0]["response"]["action"] == "cancel"


def test_ambiguous_approval(pair):
    b, t = start(pair)
    t.require(AUTH)
    t.lose = True
    with pytest.raises(Stop, match="No confirmed receipt"):
        review(b, SITE, lambda _: "continue", lambda _: "fixture")
    with pytest.raises(Stop, match="previously answered"):
        review(b, SITE, lambda _: pytest.fail(), lambda _: pytest.fail())
    assert len(t.posts) == 3


def test_options():
    request = dict(AUTH, options=[{"id": "method", "label": "Email", "field_ids": []}])
    data = decide(request, SITE, True, iter_ask(["continue", "1"]), lambda _: pytest.fail())
    assert data["fields"] == [] and data["selected_option"] == "method"


def iter_ask(values):
    iterator = iter(values)
    return lambda _: next(iterator)


@pytest.mark.parametrize(
    "origin",
    [
        None,
        ORIGIN + ".test",
        ORIGIN + "@example.com",
        "http://www.tiktok.com",
        "https://www.instagram.com",
    ],
)
def test_foreign_origin(origin):
    assert (
        decide(dict(AUTH, credential_origin=origin), SITE, True, None, None)["action"] == "cancel"
    )


def test_lost_creation(pair):
    b, t = pair
    t.lose = True
    with pytest.raises(Stop):
        b.new(SITE, 20)
    with pytest.raises(Stop):
        b.new(SITE, 20)
    assert b.check(SITE) == "uncertain"
    b.recover_creation(SITE)
    assert b.check(SITE) == "idle" and len(t.posts) == 1


@pytest.mark.parametrize("delay", [True, False])
def test_lost_post(pair, delay):
    b, t = pair
    b.new(SITE, 20)
    t.delay = delay
    t.lose = True
    assert b.begin(SITE) == "uncertain"
    assert b.check(SITE) == ("uncertain" if delay else "running")
    with pytest.raises(Stop):
        b.begin(SITE)
    assert len(t.posts) == 2


@pytest.mark.parametrize(
    "errs,status,count",
    [
        ([401], "api_denied", 1),
        ([404], "missing", 1),
        ([429], "limited", 1),
        ([503], "idle", 2),
        ([500, 502], "unreachable", 2),
    ],
)
def test_read_retry(pair, errs, status, count):
    b, t = pair
    b.new(SITE, 20)
    t.errors = errs
    assert b.check(SITE) == status
    assert t.reads == count


def test_recycle(pair):
    b, t = start(pair)
    t.session["environment"]["id"] = "other"
    assert b.check(SITE) == "recycled"


def test_unrelated_turn(pair):
    b, t = start(pair)
    t.items[0]["content"][0]["text"] = "other input"
    t.complete()
    assert b.check(SITE) == "uncertain"


def test_no_browser_evidence(pair):
    b, t = start(pair)
    t.complete()
    t.items = [i for i in t.items if i["type"] != "computer_use_call"]
    assert b.check(SITE) == "unknown"


def test_round_isolation(pair):
    from creator_access.rounds import run_round

    b, t = pair
    b.new(SITE, 20)
    calls = []

    def api(db, site, renew):
        calls.append(site)
        if site == "instagram":
            raise TimeoutError("private text")
        return db.record(site, "connected", "meta")

    issues = run_round(b, None, False, api)
    assert ("instagram", "meta", "meta_error") in issues and len(t.posts) == 1
    assert calls == ["instagram", "threads"]
    run_round(b, "same_run", False, api)
    assert len(t.posts) == 2
    t.complete()
    run_round(b, "same_run", False, api)
    run_round(b, "same_run", False, api)
    assert len(t.posts) == 2
    run_round(b, "next_run", False, api)
    assert len(t.posts) == 3


def test_signed_out_stays_paused(pair):
    from creator_access.rounds import run_round

    b, t = start(pair, False)
    t.complete("signed_out")
    run_round(b, "first", check_api=lambda *_: "connected")
    run_round(b, "second", check_api=lambda *_: "connected")
    assert len(t.posts) == 2


def test_unrelated_approval(pair):
    b, t = start(pair)
    t.require(AUTH)
    t.session["required_actions"][0]["turn_id"] = "other_turn"
    with pytest.raises(Stop):
        review(b, SITE, lambda _: pytest.fail(), lambda _: pytest.fail())
    assert len(t.posts) == 2


def test_approval_lost_after_submit(pair):
    b, t = start(pair)
    t.require(AUTH)
    t.lose = True
    with pytest.raises(Stop):
        review(b, SITE, lambda _: "continue", lambda _: "fake")
    t.complete()
    assert b.check(SITE) == "observed"
    assert len(t.posts) == 3


def test_cancel_turn(pair):
    b, t = start(pair)
    t.require(AUTH)
    assert b.cancel(SITE) == "cancelled"
    assert t.posts[-1]["events"] == [{"type": "agent.session.input.cancel"}]
    assert b.retire(SITE) == "unset"


def test_billing_rejected(pair):
    b, t = pair
    with pytest.raises(Stop):
        b.new(SITE, 0)
    assert not t.posts
    b.new(SITE, 20)
    t.session["status"] = "budget_reached"
    assert b.check(SITE) == "budget"
    with pytest.raises(Stop):
        b.begin(SITE)
    assert len(t.posts) == 1


def test_terminal_failure(pair):
    b, t = start(pair)
    t.session["status"] = "idle"
    t.turns[0]["status"] = "failed"
    assert b.check(SITE) == "browser_failed"
    assert b.state.session(SITE)["pending"] is None


def test_deny_unknown(pair):
    b, t = start(pair)
    t.require({"type": "browser_origin_access", "origin": "https://www.tiktok.com.example.test"})
    assert b.check(SITE) == "review"
    with pytest.raises(Stop):
        review(b, SITE, lambda _: pytest.fail(), lambda _: pytest.fail())
    assert len(t.posts) == 2


def test_no_terminal(pair, monkeypatch):
    import sys

    b, t = start(pair)
    t.require(AUTH)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(Stop, match="private interactive"):
        review(b, SITE)
    assert len(t.posts) == 2


def test_config(monkeypatch, tmp_path):
    from creator_access import hosted

    monkeypatch.setattr(hosted, "__file__", str(tmp_path / "creator_access" / "hosted.py"))
    assert hosted.client_from_env() is None
    config = tmp_path / ".env.local"
    config.write_text("OPENAI_API_KEY=fixture-only")
    config.chmod(0o644)
    with pytest.raises(Stop):
        hosted.client_from_env()
    config.chmod(0o600)
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid")
    with hosted.client_from_env() as client:
        assert client.base_url.host == "api.openai.com" and client.max_retries == 0


def test_cli_sdk(tmp_path, monkeypatch, capsys):
    import sys

    from creator_access.cli import main

    t = Transport()

    def factory():
        return OpenAI(
            api_key="offline",
            max_retries=0,
            base_url="https://api.openai.com/v1",
            http_client=httpx.Client(transport=httpx.MockTransport(t.handle)),
        )

    monkeypatch.setattr("creator_access.cli.client_from_env", factory)

    def invoke(*args, expected=0):
        monkeypatch.setattr(sys, "argv", ["ca", "--live", "--state-dir", str(tmp_path), *args])
        assert main() == expected
        return capsys.readouterr().out

    invoke("create", SITE, "--limit-cents", "25", "--confirm")
    invoke("probe", SITE, expected=2)
    t.complete()
    assert "Signed-in controls observed" in invoke("status", SITE)
    assert "observed" in invoke("report", "--json")
    assert "Sign-in report" in invoke("report", "--html")
    invoke("retire", SITE, "--confirm")
    assert len(t.posts) == 2
