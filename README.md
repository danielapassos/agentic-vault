![Two offset cards bearing a fingerprint and a key](assets/creator-vault.png)

# Creator Vault

A local-first password manager and authenticator for **personal, private use by one owner**. Agents can ask for sign-in help. You decide which account to use. The agent tools cannot read your passwords, authenticator keys or codes.

[Motion with sound](assets/creator-vault.mp4) &nbsp; [Operating guide](docs/operating-guide.md) &nbsp; [Security](SECURITY.md)

## Private deployment

You can run your own copy on **ChatGPT Sites** with owner-only access, or on **Cloudflare Workers** with D1, Cloudflare Access and a verified identity adapter. This repository includes the Worker and database migrations. You supply the private hosting configuration and access controls.

[Check your deployment](docs/private-deployment.md) before adding data. Never expose the development server or an unprotected Worker to the internet.

## Sync your devices

1. Open your private URL with `/#sync` in the browser that holds your saved logins. Unlock the vault, choose **Turn on sync** and wait for **Synced**.
2. On another trusted device, open the same private URL with the same account in a fresh browser profile. Choose **Open synced vault**, enter the vault passphrase there and select **Open & sync**.

Each device encrypts your logins and authenticator keys locally. Only the encrypted snapshot and its sync metadata go to your private server. Your passphrase and unfinished drafts stay on your device.

## Use one saved login

A connected chat can ask for a separate browser sign-in with `request_hosted_signin`. In **Agent access → Hosted**, match its reference, choose your login and trusted host, then approve one run, API cost and short status sharing. The companion submits the approved login through the [Agents API authentication response](https://developers.openai.com/api/docs/guides/agents-api/tools/computer-use#handle-sign-in). The chat gets a read-only receipt. Its original browser stays unchanged.

Creator Access 0.7 supports one code generated on your device or entered privately in Vault. The authenticator setup key stays on that device in both modes. This requires an online linked browser host with `--owner-code`, matching permissions and the original unlocked tab. Follow the [private host guide](companion/source/STANDBY.md#request-from-chat-with-a-saved-login). Security warnings and unresolved submissions still stop the run. Offline tests use fictional data and cannot prove live provider support.

## Try the [sign-in bridges](docs/bridges.md)

Open **Settings → Test sign-in bridges**. Try a fictional encrypted KeePass file for phone AutoFill or send a sample to a local Creator Access demo. Neither test needs an account password or API funds. A real export creates a permanent copy for one login and excludes verification keys.

## Sign in with a device password manager

Open `/guide#secure-form`, choose a task and website, and copy the instruction into that private conversation. It asks for the browser’s secure form in the original session. If offered, check the domain and choose a saved login from a supported password manager. A remote desktop alone does not provide this form. [OpenAI browser sign-in](https://learn.chatgpt.com/docs/browser) describes supported options.

Creator Vault cannot autofill the current chat tab. For automatic sign-in, stop before requesting a handoff. The separate hosted companion never changes this browser.

## Approve a manual handoff

A connected agent asks in your conversation. In a supported [chat card](docs/chat-cards.md), choose the login privately in Vault, match the card and return to **Allow handoff once** or **Decline**. You can also decide directly in **Agent requests**. No standing permission or vault sync is required.

In **Agent guide → Connect a task**, choose **Request a manual handoff** to prepare a request for one website. [An earlier comment without a receipt](docs/operating-guide.md#sign-in-and-comments) stays frozen. A separate sign-in can proceed only if it cannot send or repeat that comment. Warnings still require owner review. Approving sign-in grants no posting rights.

A request can only offer a private takeover where the browser supports it. It cannot give the agent your passphrase, passwords or verification codes.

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
| [Chat card](client/card-session.mjs) | Binds a single decision to a short-lived signing key held by the owner’s client. |
| [One-time requests](worker/owner-prompts.js) | Lets the owner approve a single handoff and withdraw it until claimed. |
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

Only the UI tests need npm dependencies. To exercise the optional Python companion and the three cross-language checks with fictional data, use a clean environment without credentials.

```sh
cd companion/source
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-tested.txt
.venv/bin/python -m pytest -q
PYTHONPATH=. .venv/bin/python ../../tests/interop.py
PYTHONPATH=. .venv/bin/python ../../tests/interop-standby.py
.venv/bin/python -IB ../../scripts/test-bridges.py
```

Changes to the bundled companion change its archive digest and therefore the guide. See [how to review a new index](docs/reviewing-the-guide.md) before updating pins.

## License

[MIT](LICENSE). The bundled [jsQR 1.4.0](client/vendor/README.md) keeps its [Apache 2.0 license](client/vendor/jsQR-LICENSE.txt). The [AutoFill writer dependencies](client/vendor/device-LICENSE.txt) use MIT licenses.
