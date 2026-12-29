"""Offline only. Signed-in owner UX, private plugin, worker, sealed ticket,
host and SDK all run. Every provider HTTP request goes to MockTransport.
"""
import json
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx
from openai import OpenAI

from creator_access.device import identity_file, probe, emit
from creator_access.hosted import Browser
from creator_access.relay import Relay, SITE_URL
from creator_access.standby import Host
from creator_access.state import State, SITES
from tests.test_autofill import NAME, PASSWORD, PW, SECRET, TOTP, USER, form
from tests.test_hosted import Transport

BRIDGE = Path(__file__).parent / "ui" / "standby-bridge.mjs"


@contextmanager
def simulated_site(site, mode):
    child = subprocess.Popen(
        ["node", str(BRIDGE), site, mode],
        text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )

    def post(op):
        child.stdin.write(json.dumps(op if isinstance(op, dict) else {"op":op})+"\n")
        child.stdin.flush()
        value=child.stdout.readline()
        if not value:
            raise RuntimeError("Fixture failed.")
        return json.loads(value)

    try:
        yield post
    finally:
        child.stdin.close()
        child.stdout.close()
        assert child.wait(timeout=15) == 0


def exercise(site,mode,expected):
    origin=SITES[site][0]
    tr=Transport()
    with simulated_site(site,mode) as post, TemporaryDirectory() as d:
        def relay_request(req):
            assert str(req.url)==SITE_URL
            assert req.headers["oai-sites-authorization"]=="Bearer synthetic-site"
            assert "authorization" not in req.headers and "cookie" not in req.headers
            obj=post(json.loads(req.content))
            return httpx.Response(obj["status"],json=obj["body"])

        def provider(req):
            assert "oai-sites-authorization" not in req.headers
            assert req.headers["authorization"]=="Bearer synthetic-project"
            if req.method=="POST":
                body=json.loads(req.content)
                event=body.get("events",[None])[0]
                if event and event["type"]=="agent.session.input.message":
                    assert all(x not in str(event) for x in (NAME,PW,SECRET.decode()))
                    assert origin in str(event)
            res=tr.handle(req)
            if req.method!="POST" or not event:
                return res
            if event["type"]=="agent.session.input.message":
                if mode=="warning":
                    tr.complete("blocked")
                else:
                    tr.require(form(USER,PASSWORD,origin=origin))
            elif event["request_id"]=="req_1":
                assert [item["value"] for item in event["response"]["fields"]]==[NAME,PW]
                if mode=="revoke":
                    assert post("revoke-local")=={"stopped":True}
                tr.require(form(TOTP,origin=origin),"req_2")
            else:
                assert event["request_id"]=="req_2" and mode=="ok"
                value=event["response"]["fields"][0]["value"]
                assert value.isdigit() and len(value)==6
                tr.complete("observed")
            return res

        with OpenAI(
            api_key="synthetic-project",base_url="https://api.openai.com/v1",max_retries=0,
            http_client=httpx.Client(transport=httpx.MockTransport(provider)),
        ) as client:
            state=State(Path(d))
            browser=Browser(state,client)
            browser.new(site,25)
            relay=Relay("synthetic-site",transport=httpx.MockTransport(relay_request))
            host=Host(browser,relay,site,origin,"creator",allow_code=True)
            try:
                if mode=="ok":
                    # Python signatures -> real UI/Worker WebCrypto -> signed slot
                    # -> read-only receipt. All HTTP below uses MockTransport.
                    probe(relay)
                    device=identity_file(Path(d),site,"creator",create=True)
                    emit(device,relay,host)
                    assert post({"op":"link-local","device":device.display})=={"linked":True}
                    emit(device,relay,host)
                    assert host.slot and len(tr.posts)==1
                else:
                    host.pair()
                assert host.tick()=="waiting"
                assert post("arm-local")=={"ready":True}
                assert host.tick()=="armed"
                assert len(tr.posts)==1
                assert post("trigger-local")=={"ready":True}
                if mode=="recycle":
                    tr.session["environment"]["id"]="new_environment"
                # Keep time consistent, while avoiding a rollover during the mock.
                real=time.time()
                shift=1 if real%30>=23 else 0
                with patch("creator_access.autofill.time.time",side_effect=lambda: real+shift):
                    # The clock cannot pause during a late code window. Let it
                    # advance in that case instead of forcing a stale code.
                    if (real+shift)%30 < 23 or mode in ("manual","recycle","warning"):
                        outcome=host.tick(wait=lambda _n:None)
                    else:
                        outcome=None
                if outcome is None:
                    outcome=host.tick(wait=lambda n:time.sleep(n) if n==1 else None)
                data=post("outcome-local")
                assert outcome==expected,(mode,outcome)
                assert data["status"]==("cancelled" if mode=="revoke" else "done")
                assert data["result"]==(None if mode=="revoke" else expected)
                assert host.slot is None and host.tick()==expected
                assert len(tr.posts)=={"ok":4,"revoke":3,"manual":3,"recycle":1,"warning":2}[mode]
                assert all(x not in "\n".join(state.db.iterdump()) for x in (NAME,PW,SECRET.decode()))
                if mode=="warning":
                    assert state.hold(site)
                print(f"PASS {site} / {mode} → {data['status']}, {expected}",flush=True)
            finally:
                host.stop()
                relay.close()
                state.close()


if __name__=="__main__":
    for platform in ("instagram","threads","tiktok"):
        exercise(platform,"ok","observed")
    for mode,expected in (("manual","verification"),("revoke","interrupted"),("recycle","recycled"),("warning","blocked")):
        exercise("instagram",mode,expected)
