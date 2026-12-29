# Creator Access · 0.6.0

> **Source example only.** The public build uses a reserved, non-routable Site address. Use fictional data. The hosted browser paths require separate approval and can incur API charges. Do not enter credentials or install services to run the demo.

An optional, owner-operated companion to [Creator Vault](https://vault.example.invalid/). It handles a single approved sign-in through a separate OpenAI Agents API application. No social account, API key or paid browser is needed for the offline exercise. The software has been tested with synthetic accounts and simulated API responses. It has no independent security audit or verified live social login.

**Keep this program and its private terminal under your control.** Only pair a request you started. Never send a pairing file, approval file, fingerprint, password, authenticator setup key, code or backup to a chat or agent. An untrusted host could keep the credentials it receives. The time and usage limits assume a trusted, unmodified companion.

## Start with your private Linux host

Use [LINUX.md](LINUX.md) to prepare the host and test a signed connection. No browser, project key or social login is needed for setup. The owner can share a short-lived status receipt with a task. An agent never gets an administrator terminal. Keep the browser service disabled until a live test and budget are authorized.

## One-run hosted checks

[STANDBY.md](STANDBY.md) covers the optional private service. It can hold one short-lived authorization for a separate Agents API browser while your own device sleeps. It includes a readiness check, a Linux service template and a private trigger for one task. The manual exercise below remains available. Installing the package enables neither path.

## Try it with a fictional login

Use a private Mac or Linux computer with Python 3.11 or newer. Unzip the archive. In Terminal, enter the extracted Creator-Access folder. For example, type `cd `, drag the folder into Terminal and press Return. Read the code before trusting it. The installation step downloads dependencies. The demo itself has no provider traffic.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-tested.txt
.venv/bin/python -m creator_access autofill-demo
```

1. Leave the terminal open. It displays a public request file ending in **.cvpair**, the exact website and a 12-character fingerprint. For a hidden folder in a Mac file picker, press Shift–Command–G and paste the file path.
2. In the private Site, save a fictional login for **https://studio.example**, with an invented username and password. Never use a real password for this exercise. Save a separate passphrase for your vault. You can use an empty trusted browser profile if you prefer to keep this exercise separate.
3. Open that login, choose **Agent autofill** and select the **.cvpair** file. Check that the website and login are correct. Enter the fingerprint from your own terminal. Leave the authenticator option off and keep 15 minutes selected.
4. Choose **Download one-use approval**. In the original terminal type the local path to the downloaded **.cvfill** file and press Return. If your browser has added a number, use the exact filename. The exercise should say that the fictional username and password matched. It never submits a form.
5. Remove the downloaded approval after use. Closing the process discards its private key. Restart the exercise for a new pairing. In a temporary vault you can delete the fictional login after testing.

Run `.venv/bin/python -m pytest -q` for the included synthetic test suite. Tests intercept the API transport or use local fixtures.

## What is approved

- One saved username and password for one exact HTTPS origin, browser session, environment and sign-in turn. The public request expires in 15 minutes. The app accepts a matching encrypted response once and opens it in memory. A clock jump, an expired pairing or an incorrect file ends the attempt. The private key is never intentionally persisted.
- The approval window starts when the companion accepts the file. Choose 15 minutes for an immediate sign-in or up to eight hours for standby. The process must stay running. Closing the Site, disabling sync or deleting a login cannot cancel an exported approval. Stop the trusted companion with **Ctrl-C**. Any completed submission or established browser session persists independently.
- **Include authenticator setup key** is off by default. Enabling it gives the host a reusable account secret. It allows the host to generate future codes, even though this implementation answers only one explicit authenticator step after the selected username and password. This combines factors on one device. Keep another recovery method and use attended verification for greater separation. Prefer fictional credentials during evaluation.
- This is a one-use capability for an honest host. It cannot revoke a copied password or setup key, prevent local malware, guarantee memory erasure, or protect a workstation controlled by an agent. Never run the private companion in an agent-controlled shell. If compromise is suspected, use a trusted device to rotate the affected credentials and review sessions.
- The vault's passphrase, other logins and recovery codes are never requested. The companion sends matching values through a dedicated browser authentication response to the Agents API. Credentials never belong in ordinary model prompts, tools, terminal arguments or logs. The application and remote browser service are trusted with submitted fields. The code deliberately avoids printing them.

## Optional live operation

Live use needs separate consent for costs, a protected project key, access to the OpenAI Agents API and a compatible hosted browser sign-in. This is separate from the ChatGPT cloud browser and its schedules. The commands below are examples for a future approved setup. No credentials are included. No service, session or task is created on installation.

1. Use a private host under your control. Keep the process isolated from agent shells and log collection. Have the operator bind **OPENAI_API_KEY** privately to this process. Run `.venv/bin/python -m creator_access diagnose` for a local presence check. Keep authenticator secrets and recovery codes out of environment variables. The vault and autofill do not need Meta or TikTok developer keys.
2. Review the existing state with `.venv/bin/python -m creator_access report`. Resolve holds, uncertain actions and incorrect account bindings directly with the owner. **Never clear a hold merely to continue.** The state directory defaults to **~/.creator-access**. Use the same private directory for both terminal commands in standby mode.
3. Use a confirmed idle session for the target site. Only after separate approval for billing, if there is no session, the operator may provision one with `.venv/bin/python -m creator_access --live create instagram --limit-cents 25 --confirm`. This budget is best effort and may be exceeded. Check with `.venv/bin/python -m creator_access --live status instagram`. Never repeat a creation whose outcome is uncertain. Review the original project first.
4. Pair for one immediate sign-in using `.venv/bin/python -m creator_access --live autofill instagram --confirm`. Follow the request-file steps above with the exact saved site. Approve only when you recognize the destination and expected account. Do not use this command to investigate a security warning.
5. Alternatively, for a single later login start `.venv/bin/python -m creator_access --live autofill instagram --standby --confirm` and complete pairing. Leave the process open. The standby process waits for the next explicit `.venv/bin/python -m creator_access --live signin instagram` command in a second trusted terminal or owner-authorized controller. It does not schedule or initiate the sign-in on its own. A different task ends the approval. The private Site can be closed once the companion accepts the approval.
6. Substitute **threads** or **tiktok** as needed. The default host includes **www**. For an exact apex host, add e.g. `--origin https://instagram.com` to both the autofill and signin commands. Each site requires its own session and pairing. An Instagram approval cannot sign in to Threads. Redirects to another login origin require separate review. Never widen the allowlist because a page asked you to.
7. Trust a signed-in observation only when the same turn finishes with visible account controls. A submission receipt proves only that the API accepted the reply. A public feed alone is insufficient. Verify the intended account before further actions. This app conducts sign-in checks only. It never engages, publishes or changes an account.

### If the login pauses

The companion deliberately stops for origin approvals, unrecognized form labels, verification links, generic codes, SMS, email, device verification, passkeys, QR login, security warnings and unsupported methods. A security warning needs a separate owner decision. Preserve the current session. For an expected prompt review the original request privately in a trusted terminal, using `.venv/bin/python -m creator_access --live review instagram` only if authorized. No response should ever go in chat.

A network failure after submit leaves a local uncertain operation. Use `.venv/bin/python -m creator_access pending instagram` and check the existing session and original receipt before resolving anything. Never retry a potentially submitted login blindly. The operator may cancel a tracked active turn or retire a finished session only with separate confirmation. Restrict each host to a single operator.

If the Mac is the host, keep it awake for standby. An isolated, always-on, owner-controlled machine can run the same companion while the Mac sleeps. Transfer only the public request and encrypted response over a private authenticated channel, and confirm the fingerprint directly on the trusted host. No always-on service is provisioned here.

## References

The [Agents API sign-in protocol](https://developers.openai.com/api/docs/guides/agents-api/tools/computer-use#handle-sign-in) is separate from the [ChatGPT cloud browser](https://help.openai.com/en/articles/20001280-using-cloud-browser-in-chatgpt). The response file uses [compact JWE](https://www.rfc-editor.org/rfc/rfc7516.html) with RSA-OAEP-256 and A256GCM. It contains one approved login bound to the public pairing request. Authenticator support uses [time-based codes](https://www.rfc-editor.org/rfc/rfc6238.html), with 6 digits, a 30-second period and SHA-1. The companion accepts setup keys of at least 128 bits.
