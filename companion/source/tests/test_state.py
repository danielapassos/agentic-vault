import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from creator_access.cli import main
from creator_access.hosted import Browser
from creator_access.report import render, summary
from creator_access.state import State, Stop


@pytest.fixture
def db(tmp_path):
    s = State(tmp_path)
    yield s
    s.close()


def test_ledger(db):
    assert db.reserve("tiktok", "opaque_a")
    assert not db.reserve("tiktok", "opaque_a")
    assert db.outstanding("tiktok") == 1
    db.resolve("tiktok", "opaque_a", "not_sent")
    assert not db.reserve("tiktok", "opaque_a")
    assert db.outstanding("tiktok") == 0
    assert db.reserve("threads", "opaque_a")
    assert db.outstanding("threads") == 1
    with pytest.raises(Stop):
        db.resolve("threads", "opaque_a", "unconfirmed")
    with pytest.raises(Stop):
        db.resolve("threads", "other", "confirmed")


def test_concurrent_reservation(db):
    def reserve(_):
        state = State(db.root)
        try:
            return state.reserve("instagram", "one")
        finally:
            state.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(reserve, range(10))) == 1


def test_site_lock(db):
    with db.lock("threads"):
        with pytest.raises(Stop), db.lock("threads"):
            pass
        with db.lock("instagram"):
            pass
    with db.lock("threads"):
        pass


def test_hold_sticks(db):
    db.record("instagram", "blocked")
    db.record("instagram", "observed")
    assert not db.reserve("instagram", "x")
    assert db.hold("instagram") == "blocked"
    assert db.reserve("threads", "x")
    db.clear_hold("instagram")
    assert db.reserve("instagram", "x")


def test_report(db):
    db.record("threads", "signed_out", at=1)
    db.record("threads", "observed", at=90000)
    db.record("threads", "connected", "meta", at=100)
    data = summary(db, now=90500)
    assert data["platforms"]["threads"]["browser"]["previous"] == "signed_out"
    assert data["platforms"]["threads"]["meta"]["stale"]
    assert not data["platforms"]["threads"]["browser"]["stale"]
    assert "was Sign-in screen observed" in render(data)
    assert json.loads(render(data, True)) == data


def test_redaction(db):
    db.bind("threads", "sess_never_print")
    b = Browser(db, None)
    assert b.check("threads") == "no_key"
    assert b.check("instagram") == "unset"
    assert "never_print" not in render(summary(db), True)
    with pytest.raises(Stop):
        db.record("tiktok", "private text")


def test_symlink_fails(tmp_path):
    (tmp_path / "checks.sqlite3").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(Stop):
        State(tmp_path)


def test_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("creator_access.cli.client_from_env", lambda: None)
    monkeypatch.setattr(
        "sys.argv", ["ca", "--live", "--state-dir", str(tmp_path), "check", "--json"]
    )
    assert main() == 2
    assert len(json.loads(capsys.readouterr().out)["platforms"]) == 3
    monkeypatch.setattr(
        "sys.argv", ["ca", "--live", "--state-dir", str(tmp_path), "probe", "instagram"]
    )
    assert main() == 1
    assert "unavailable" in capsys.readouterr().err


def test_html(db):
    from creator_access.html import dashboard

    for site in ["instagram", "threads", "tiktok"]:
        db.record(site, "startup", "cloud")
    db.record("instagram", "blocked")
    db.record("threads", "observed")
    db.record("threads", "idle")
    db.record("threads", "connected", "meta")
    db.record("tiktok", "unknown", at=2)
    db.reserve("tiktok", "private_action")
    html = dashboard(summary(db))
    assert html.count("<article>") == 3
    assert "On hold" in html and "Unconfirmed operations" in html
    assert (
        "Cloud browser unavailable" in html and "Stale" in html and "Last browser evidence" in html
    )
    assert "private_action" not in html and "<script" not in html and "<form" not in html


def test_operator_workflow(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("creator_access.cli.client_from_env", lambda: None)

    def run(*args, code=0):
        monkeypatch.setattr("sys.argv", ["ca", "--live", "--state-dir", str(tmp_path), *args])
        assert main() == code
        return capsys.readouterr().out

    for site in ["INSTAGRAM", "THREADS"]:
        for field in ["APP_ID", "APP_SECRET", "REDIRECT_URI", "USERNAME"]:
            monkeypatch.delenv(site + "_" + field, raising=False)
    assert "No live" in run("diagnose")
    run("record-cloud", "all", "startup")
    run("record-cloud", "all", "signed_out", code=1)
    run("record-cloud", "threads", "observed", "--at", "2024-02-01T16:00:00+00:00")
    run("record-cloud", "threads", "observed", "--at", "2024-02-01T16:00:00", code=1)
    assert "Cloud browser unavailable" in run("report", "--html")
    assert "startup" in run("report", "--json")
    run("hold", "instagram")
    run("reserve", "instagram", "post_a", code=1)
    run("clear-hold", "instagram", "--confirm")
    run("reserve", "instagram", "post_a")
    assert "post_a" in run("pending", "instagram")
    run("resolve", "instagram", "post_a", "confirmed")
    run("reserve", "instagram", "post_a", code=1)
    assert "unlinked" in run("round", "--json", code=2)
    run("status", "instagram", code=2)
    run("forget", "instagram", "--confirm", code=1)
    run("cancel", "tiktok", "--confirm", code=1)
    run("create", "threads", "--limit-cents", "30", "--confirm", code=1)
    run("recover", "threads", code=1)
    run("retire", "tiktok", "--confirm", code=1)


@pytest.mark.parametrize(
    "args",
    [
        ["create", "instagram", "--limit-cents", "20", "--confirm"],
        ["probe", "tiktok"],
        ["signin", "threads"],
        ["review", "instagram"],
        ["meta", "threads", "--renew"],
        ["round", "--probe-id", "example"],
        ["check"],
        ["status", "tiktok"],
        ["connect", "instagram", "--cert", "none", "--key-file", "none"],
    ],
)
def test_offline_default(args, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["ca", *args])
    monkeypatch.setattr("creator_access.cli.client_from_env", lambda: pytest.fail())
    assert main() == 1
    assert "Offline by default" in capsys.readouterr().err


def test_brief_separates_browsers(db):
    from creator_access.report import brief

    for site in ("instagram", "threads", "tiktok"):
        db.record(site, "startup", "cloud", at=1000)
        db.record(site, "observed", "browser", at=1000)
    message, issues = brief(db, now=1200)
    assert issues and message.count("Check the browser connection") == 1
    assert "Instagram, Threads, TikTok" in message
    assert not brief(db, "browser", now=1200)[1]
    assert brief(db, "browser", now=5000)[1]
    db.record("instagram", "verification", "browser", at=2000)
    assert "Ignore the old prompt" in brief(db, "browser", now=2300)[0]
    assert "Ignore the old prompt" not in brief(db, "browser", now=2299)[0]


def test_brief_unresolved(db):
    from creator_access.report import brief

    db.reserve("tiktok", "opaque_action")
    db.record("threads", "signed_out", "cloud")
    db.record("instagram", "blocked", "cloud")
    text, issues = brief(db)
    assert issues and "opaque_action" not in text
    assert "uncertain" in text and "security warning" in text and "sign in privately" in text
