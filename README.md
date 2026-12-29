![Two offset cards bearing a fingerprint and a key](assets/creator-vault.png)

# Creator Vault

A local-first password manager and authenticator with an inbox for agent sign-in requests. An agent can ask for help with a specific account. The owner controls the decision. The agent tools have no endpoint for reading passwords, setup keys or codes.

**Experimental. Use fictional data.** This project hasn’t had an independent security audit. The local preview simulates identity. Keep it on loopback.

[Watch the cards with sound](assets/creator-vault.mp4) · [Operating guide](docs/operating-guide.md) · [Security boundaries](SECURITY.md)

## Reproduce a missed instruction

2 agents each requested 11 guide pages. Both missed the same 4 required pages. Reproduce their selection with synthetic data by running this command from the project root.

```sh
npm run demo
```

Use Node.js 24 with npm, Python 3.11+ and Bash. The demo runs in memory with no install, accounts, browser or API keys.

```text
Offline example 1    11 pages returned, 9/13 required pages present
Stopped before check    Missing linux, host-access, standby, standby-2
Offline example 2    13/13 required pages verified, local tool fields match
ready    The local review store is readable. No login or host was checked.
```

The first example fails closed. The second starts with a complete fixture and reads the local review store once. [The verifier](scripts/verify-guide.mjs) checks a set of pages against a pinned index. It cannot prove someone read those pages, authorize a task or enforce another client’s behavior.

## Try the interface

Run `npm run dev` and open `http://127.0.0.1:4173/` in a temporary browser profile. Use made-up entries. Try switching away mid-edit, resuming an encrypted draft, then inspecting the agent guide at `/guide`.

The preview gives every local caller the same fictional identity. The server database lives in memory. Browser data persists until you clear the profile. Never expose this preview through a tunnel or a public listener.

## Inside the project

| Component | What it does |
| --- | --- |
| [Vault worker](client/vault-worker.js) | Encrypts entries and local drafts with Web Crypto. Generates 6-digit TOTP codes on device. |
| [Review inbox](worker/reviews.js) | Checks owner, scope, expiry and revocation before accepting a request. |
| [Guide reader](scripts/guide-sections.mjs) | Splits the manual into 23 pages with dependencies, byte limits and SHA-256 checks. |
| [Creator Access](companion/source/) | Optional Python companion for a separate browser session. A trusted process can decrypt an explicitly approved login. |

The public build uses an inert example address. Hosted execution is separate from ChatGPT’s cloud browser. It can submit credentials and incur API charges in a separately configured installation. The demo never starts it. There is no automatic password-provider integration for scheduled ChatGPT tasks in this repo.

## Tests

```sh
npm test
npm --prefix tests/ui ci --ignore-scripts
npm run test:ui
```

Only the UI tests need npm dependencies. To exercise the optional Python companion and the 2 cross-language checks with mocked transports, use a clean environment without credentials.

```sh
cd companion/source
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-tested.txt
.venv/bin/python -m pytest -q
PYTHONPATH=. .venv/bin/python ../../tests/interop.py
PYTHONPATH=. .venv/bin/python ../../tests/interop-standby.py
```

Changes to the bundled companion change its archive digest and therefore the guide. See [how to review a new index](docs/reviewing-the-guide.md) before updating pins.

## License

[MIT](LICENSE). The bundled [jsQR 1.4.0](client/vendor/README.md) keeps its [Apache 2.0 license](client/vendor/jsQR-LICENSE.txt).
