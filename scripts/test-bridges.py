"""Offline interop with the companion ZIP and practice worker embedded in this build.

Run after building, using a Python environment with the companion dependencies.
No API client, account, saved login, real host, browser, network or credentials.
"""
import base64
import json
from pathlib import Path
import subprocess
import sys
import zipfile
from io import BytesIO

root = Path(__file__).resolve().parents[1]
archive = root / "companion/Creator-Access.zip"
artifact = (root / "dist/server/index.js").read_text(encoding="utf-8")


def constant(name):
    prefix = "const " + name + "="
    line = next(row for row in artifact.splitlines() if row.startswith(prefix))
    return json.loads(line[len(prefix) : -1])


def send(pair):
    """The child runs only static code built into the local practice worker."""
    data = {"pair": pair.raw.decode(), "verifier": pair.fingerprint}
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", """
        import {Worker} from 'node:worker_threads';
        import {readFileSync} from 'node:fs';
        const {source,input}=JSON.parse(readFileSync(0,'utf8'));
        const w=new Worker("const {parentPort}=require('node:worker_threads');"+
          "globalThis.self=globalThis;globalThis.fetch=()=>{throw Error()};"+
          "globalThis.postMessage=m=>parentPort.postMessage(m);"+
          "parentPort.on('message',data=>self.onmessage({data}));\\n"+source,{eval:true,execArgv:[]});
        w.once('message',m=>{process.stdout.write(JSON.stringify(m));w.terminate()});
        w.postMessage(input);
        """],
        input=json.dumps({"source": worker, "input": data}),
        timeout=30,
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def rejected(action):
    try:
        action()
    except Stop:
        return True
    return False


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without optimization so assertions are active.")
    embedded = base64.b64decode(constant("COMPANION"), validate=True)
    assert embedded == archive.read_bytes()
    assert zipfile.ZipFile(BytesIO(embedded)).testzip() is None
    sys.path.insert(0, str(archive) + "/Creator-Access")
    from creator_access.autofill import DEMO_ORIGIN, Pairing, Stop, prepare_response
    assert str(archive) in sys.modules[Pairing.__module__].__file__

    worker = json.loads(constant("LIBRARY").split("const sampleSource=", 1)[1].split(";\n", 1)[0])
    pair = Pairing.start(DEMO_ORIGIN, "demo_session", "demo_environment")
    sent = send(pair)
    ticket = sent["ticket"].encode("ascii")
    assert sent["expires"] == pair.deadline
    grant = pair.accept(ticket)
    try:
        assert rejected(lambda: pair.accept(ticket))
        grant.valid()
        assert grant.lifetime == 900 and not grant.setup
        request = {
            "type": "browser_authentication",
            "credential_origin": DEMO_ORIGIN,
            "options": [],
            "fields": [
                {"id": field, "type": field, "required": True, "label": field.title()}
                for field in ("username", "password")
            ],
        }
        assert rejected(lambda: prepare_response(grant, {**request, "credential_origin": "https://wrong.example"}))
        assert rejected(lambda: prepare_response(grant, {**request, "reason": "security warning"}))
        reply, fields = prepare_response(grant, request)
        assert fields == {"username", "password"}
        assert [f["value"] for f in reply["fields"]] == ["sample@example.invalid", "Fictional-only-42!"]
        reply.clear()
        grant.done.update(fields)
        assert rejected(lambda: prepare_response(grant, request))
    finally:
        grant.close()
    assert rejected(grant.valid)
    print("PASS embedded practice worker → bundled Creator Access, fictional fields matched once. No submission.")
