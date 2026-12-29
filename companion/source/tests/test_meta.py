from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.fernet import Fernet

from creator_access.consent import handle
from creator_access.meta import DAY, Config, Meta, MetaError, SealedStore
from creator_access.state import State, Stop


@pytest.fixture(params=["instagram", "threads"])
def channel(request, tmp_path):
    site = request.param
    cfg = Config(
        site, "10001", "EXAMPLE-APP-SECRET", "https://creator.test:8443/oauth/" + site, "creator"
    )
    state = State(tmp_path)
    vault = SealedStore(state, Fernet.generate_key())
    clock = [100000000]
    calls = []

    def transport(req):
        calls.append(req)
        assert req.url.scheme == "https"
        graph = "graph.instagram.com" if site == "instagram" else "graph.threads.com"
        if req.method == "POST":
            assert req.url.host == ("api.instagram.com" if site == "instagram" else graph)
            assert req.url.path == "/oauth/access_token"
            assert b"fixture_code" in req.content and b"EXAMPLE-APP-SECRET" in req.content
            data = {"access_token": "SHORT", "user_id": 17841405793187218}
            if site == "instagram":
                data = {"data": [dict(data, permissions="instagram_business_basic")]}
            return httpx.Response(200, json=data)
        assert req.url.host == graph and req.method == "GET"
        if req.url.path.endswith("/me"):
            assert req.headers["authorization"].startswith("Bearer ")
            if meta.failure:
                return httpx.Response(400, json={"error": {"code": 190}})
            return httpx.Response(
                200,
                json={
                    "username": meta.username,
                    "id": "17841405793187218",
                    "user_id": "17841405793187218",
                },
            )
        grant = "ig" if site == "instagram" else "th"
        if req.url.path == "/refresh_access_token":
            assert req.url.params["grant_type"] == grant + "_refresh_token"
            assert req.url.params["access_token"] == "SENSITIVE-TOKEN-LONG"
            if meta.broken:
                return httpx.Response(500, json={"error": "server"})
            return httpx.Response(
                200, json={"access_token": "SENSITIVE-FRESH", "expires_in": 60 * DAY}
            )
        assert req.url.path == "/access_token"
        assert req.url.params["grant_type"] == grant + "_exchange_token"
        return httpx.Response(
            200, json={"access_token": "SENSITIVE-TOKEN-LONG", "expires_in": 60 * DAY}
        )

    meta = Meta(
        cfg, state, vault, httpx.Client(transport=httpx.MockTransport(transport)), lambda: clock[0]
    )
    meta.calls = calls
    meta.clock = clock
    meta.broken = meta.failure = False
    meta.username = "creator"
    yield meta
    meta.http.close()
    state.close()


def begin(m):
    url, cookie = m.begin()
    params = parse_qs(urlsplit(url).query)
    assert "SECRET" not in url
    assert params["scope"] == [m.provider.scope]
    return params["state"][0], cookie, "fixture_code"


def test_consent(channel):
    m = channel
    host = "creator.test:8443"
    start = "/connect/test"
    assert handle(m, "other.test", start, "", start)[0] == 400
    code, h, _ = handle(m, host, start, "", start)
    assert code == 303 and "HttpOnly" in h["Set-Cookie"] and "Secure" in h["Set-Cookie"]
    cookie = h["Set-Cookie"].split(";")[0]
    state = parse_qs(urlsplit(h["Location"]).query)["state"][0]
    path = "/oauth/" + m.config.site + "?state=" + state + "&code=fixture_code"
    assert handle(m, host, path + "&code=second", cookie, start)[0] == 400
    assert handle(m, host, path, "", start)[0] == 400
    assert handle(m, host, path, cookie, start)[0] == 200
    assert len(m.calls) == 3
    with pytest.raises(Stop):
        handle(m, host, path, cookie, start)


def test_refresh(channel, tmp_path, caplog):
    m = channel
    assert m.health(True) == "unset"
    args = begin(m)
    assert m.finish(*args) == "connected"
    with pytest.raises(Stop):
        m.finish(*args)
    assert m.health(True) == "connected"
    m.clock[0] += 54 * DAY
    assert m.health() == "refresh"
    assert m.health(renew=True) == "renewed"
    assert m.health(renew=True) == "connected"
    assert sum(r.url.path == "/refresh_access_token" for r in m.calls) == 1
    assert m.vault.get(m.config)["token"] == "SENSITIVE-FRESH"
    m.clock[0] += 30 * DAY
    assert m.health() == ("grant_due" if m.config.site == "threads" else "connected")
    m.clock[0] += 31 * DAY
    count = len(m.calls)
    assert m.health(True) == "expired"
    assert len(m.calls) == count
    for f in tmp_path.iterdir():
        data = f.read_bytes()
        assert b"SENSITIVE-" not in data and b"EXAMPLE-APP-SECRET" not in data
    assert "SENSITIVE-" not in caplog.text


def test_bad_refresh(channel):
    m = channel
    m.finish(*begin(m))
    m.clock[0] += 54 * DAY
    m.broken = True
    assert m.health(True) == "meta_error"
    assert m.vault.get(m.config)["token"] == "SENSITIVE-TOKEN-LONG"


def test_identity(channel):
    m = channel
    m.username = "other"
    with pytest.raises(MetaError) as exc:
        m.finish(*begin(m))
    assert exc.value.state == "wrong_account"
    assert m.vault.get(m.config) is None


def test_revoke(channel):
    m = channel
    m.finish(*begin(m))
    m.failure = True
    assert m.health() == "expired"


def test_invalid_state(channel):
    m = channel
    n, c, k = begin(m)
    with pytest.raises(Stop):
        m.finish(n + "x", c, k)
    with pytest.raises(Stop):
        m.finish(n, "other", k)
    m.clock[0] += 601
    with pytest.raises(Stop):
        m.finish(n, c, k)
    assert not m.calls


def test_no_redirect(channel):
    m = channel
    m.http.close()
    m.http = httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(302, headers={"Location": "https://other.test/"})
        )
    )
    with pytest.raises(MetaError):
        m.finish(*begin(m))
    assert m.vault.get(m.config) is None


def test_wrong_key(channel):
    m = channel
    m.finish(*begin(m))
    with pytest.raises(Stop):
        SealedStore(m.state, Fernet.generate_key()).get(m.config)


def test_local_tls_handshake(channel, tmp_path, monkeypatch):
    import socket
    import ssl
    import sys
    from concurrent.futures import ThreadPoolExecutor
    from dataclasses import replace
    from queue import Queue

    import trustme

    from creator_access import consent

    ca = trustme.CA()
    leaf = ca.issue_cert("127.0.0.1")
    cert = tmp_path / "callback.crt"
    key = tmp_path / "callback.key"
    leaf.cert_chain_pems[0].write_to_path(cert)
    leaf.private_key_pem.write_to_path(key)
    tls = ssl.create_default_context()
    ca.configure_trust(tls)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    c = channel.config
    channel.config = replace(c, callback=f"https://127.0.0.1:{port}/oauth/{c.site}")
    links = Queue()
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(
        consent, "print", lambda x: links.put(x) if x.startswith("https") else None, raising=False
    )

    def client():
        with httpx.Client(
            verify=tls, trust_env=False, follow_redirects=False, timeout=4
        ) as browser:
            url = links.get(timeout=3)
            response = browser.get(url)
            assert response.status_code == 303
            assert response.headers["cache-control"] == "no-store"
            assert response.headers["referrer-policy"] == "no-referrer"
            dest = response.headers["location"]
            assert dest.startswith(channel.provider.authorize + "?")
            nonce = parse_qs(urlsplit(dest).query)["state"][0]
            final = browser.get(
                channel.config.callback, params={"state": nonce, "code": "fixture_code"}
            )
            assert final.status_code == 200
            assert "fixture_code" not in final.text and not list(browser.cookies.keys())

    with ThreadPoolExecutor(max_workers=1) as ex:
        future = ex.submit(client)
        before = consent.time.monotonic()
        import time
        from types import SimpleNamespace

        monkeypatch.setattr(
            consent,
            "time",
            SimpleNamespace(monotonic=lambda: before + 999 if future.done() else time.monotonic()),
        )
        consent.serve(channel, cert, key)
        future.result()
    assert channel.vault.get(channel.config)["token"] == "SENSITIVE-TOKEN-LONG"
