"""Offline only. Signed-in owner UX, private plugin, worker, sealed ticket,
host and SDK all run. Every provider HTTP request goes to MockTransport.
"""
import json
import subprocess
import time
from contextlib import contextmanager, nullcontext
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
    single=mode.startswith("private_")
    invitation=mode in ("private_chat","private_form")
    origin=SITES[site][0]
    tr=Transport()
    with simulated_site(site,mode) as post, TemporaryDirectory() as d:
        if single:
            assert post({"op":"clock-local","time":int(time.time()*1000)})=={"set":True}

        def relay_request(req):
            assert str(req.url)==SITE_URL
            assert req.headers["oai-sites-authorization"]=="Bearer synthetic-site"
            assert "authorization" not in req.headers and "cookie" not in req.headers
            incoming=json.loads(req.content)
            if single:
                # Keep both synthetic sides and the worker on the same clock,
                # including across a second unlock or slow local RSA generation.
                assert post({"op":"clock-local","time":int(time.time()*1000)})=={"set":True}
            if mode in ("private_warning","private_method","private_origin"):
                assert incoming["op"]!="askCode"
            if mode=="private_tampered" and incoming["op"]=="askCode":
                packet=incoming["packet"]
                incoming["packet"]=("A" if packet[0]!="A" else "B")+packet[1:]
            obj=post(incoming)
            if incoming["op"]=="takeCode":
                if mode=="private_change":
                    tr.require(form(TOTP,origin=origin),"req_changed")
                if mode=="private_lost":
                    raise httpx.ReadTimeout("fictional lost response")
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
                prompt=form(TOTP,origin=origin)
                if mode=="private_warning":prompt["reason"]="Security warning"
                if mode=="private_method":prompt["reason"]="Enter SMS code"
                if mode=="private_origin":prompt["credential_origin"]="https://tiktok.com"
                tr.require(prompt,"req_2")
            else:
                assert event["request_id"]=="req_2" and mode in (
                    "ok","private_saved","private_manual","private_resume","private_chat","private_form"
                )
                value=event["response"]["fields"][0]["value"]
                assert value.isdigit() and len(value)==6
                if mode in ("private_manual","private_resume","private_form"):
                    assert value=="031457"
                if mode in ("private_saved","private_chat"):
                    from cryptography.hazmat.primitives.hashes import SHA1
                    from cryptography.hazmat.primitives.twofactor.totp import TOTP as Authenticator
                    assert value==Authenticator(SECRET,6,SHA1(),30).generate(int(time.time())).decode()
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
            host=Host(browser,relay,site,origin,"creator",allow_code=not single,owner_code=single)
            try:
                if mode=="ok" or invitation:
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
                if not invitation:
                    assert host.tick()=="armed"
                    assert post("trigger-local")=={"ready":True}
                assert len(tr.posts)==1
                if mode=="recycle":
                    tr.session["environment"]["id"]="new_environment"
                # Keep time consistent, while avoiding a rollover during the mock.
                real=time.time()
                shift=1 if real%30>=23 else 0
                # The private round trip can include a fresh tab and a second
                # unlock. Its synthetic wall clock advances with monotonic time.
                with nullcontext() if single else patch("creator_access.autofill.time.time",side_effect=lambda: real+shift):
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
                assert data["state" if invitation else "status"]==("cancelled" if mode in ("revoke","private_revoked") else "done")
                assert data["result"]==(None if mode in ("revoke","private_revoked") else expected)
                assert host.slot is None and host.tick()==expected
                if single:
                    assert len(tr.posts)==(4 if expected=="observed" else 3)
                else:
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
    for mode,expected in (
        ("chat","observed"),("form","observed"),("tampered","review"),("saved","observed"),("manual","observed"),("resume","observed"),
        ("change","review"),("revoked","interrupted"),("warning","review"),
        ("method","review"),("origin","review"),("lost","review"),
    ):
        now=(int(time.time())//30+1)*30+5
        start=time.monotonic()
        with patch("time.time",side_effect=lambda: now+(time.monotonic()-start)):
            exercise("tiktok","private_"+mode,expected)
