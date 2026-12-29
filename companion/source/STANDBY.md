# Creator Access · Hosted checks

> **Source example only.** The public build uses a reserved, non-routable Site address. Use fictional data. The hosted browser paths require separate approval and can incur API charges. Do not enter credentials or install services to run the demo.

Use this when you want one task to start **one sign-in check** on a browser that belongs to your own Agents API project. The owner can also start the check directly. The host stays idle until you pair it. Existing ChatGPT browser tabs, scheduled tasks, social settings and publishing are unchanged.

The private Site coordinates an encrypted handoff. An owner-operated host does the work. Keep the host on a machine you trust with the selected login, separate from agent shells and ordinary browsing. If your Mac is that machine it must stay awake. A dedicated Linux machine can run while the Mac sleeps. The optional service included here does not provision any machine, set a budget, install a schedule or grant anyone access by itself.

**Start with fictional data.** This release has been tested with simulated browser responses. It has no independent security audit. A submitted login can affect a real account. Only you can authorize API charges and a live trial.

## 1. Check the installation offline

Use Python 3.11 or newer on macOS or Linux from the extracted Creator-Access directory. Installing the dependencies needs a package source. The tests and doctor command do not contact an account or provider.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-tested.txt
.venv/bin/python -m pytest -q -W error
.venv/bin/python -m creator_access.standby doctor instagram
```

Doctor reports **missing or invalid** and **needs setup or review** on a new machine and exits with status 2. That is expected before setup. It checks local files and checkpoints only. The manual fictional exercise in README.md is also available. Never test with a recovery code.

## 2. Prepare the trusted host

Use a dedicated operating system account, encrypted storage, a synchronized clock and a private terminal. Keep the Site owner-private. Prevent other accounts and agents from reading process memory, logs, local sockets and credential files. Disable tracing and core dumps. Review the code, package source and managed host administrator access before use.

Use your secret manager to supply two distinct files in an owner-only credentials directory outside this release. Each file contains a single unquoted value, with an optional trailing newline. Only the service account may read it. Use directory mode 0700 and file mode 0400 or 0600. Do not place live credentials in source, task instructions, command lines, environment variables or chat.

| Private file | Purpose |
| --- | --- |
| openai-key | A project key approved for the Agents API. Use an isolated project and monitor spending. |
| site-token | The existing Sites service-access credential for [this private Site](https://vault.example.invalid/). It can only be sent to that exact Site. It does not supply the owner's identity or grant review access. |

An authorized administrator must provision the existing Site service credential through an approved secret channel. If that channel is unavailable, leave the service off. Never copy a browser cookie, send a key through chat or change the Site's visibility. The owner vault passphrase and social logins do not belong in this directory.

For the examples below, set a local shell variable to the absolute **path** of the protected directory. No credentials go in the command. Use the same service account and state directory for every command for a given browser.

```sh
KEYS="$HOME/.creator-service"
.venv/bin/python -m creator_access.standby doctor instagram --credentials "$KEYS"
```

Before provisioning, you can check only the private Site. This command sends the Site service token to the fixed private Site address and reads schema availability. It does not load a project key, run an agent, contact a social site, create a request or decrypt an account. If unavailable, verify the Site, access and network privately.

```sh
.venv/bin/python -m creator_access.standby check-site --credentials "$KEYS" --live
```

**Managed networks.** By default the relay ignores system proxy settings. If the direct check cannot connect and you control and trust the network settings, add `--site-system-network` to check-site, provision and serve. This uses your configured HTTPS proxy and certificate authorities only for the fixed private Site. Redirects stay off and TLS verification stays on. A network administrator who can inspect HTTPS could see the service token and sealed traffic. Never opt in on an untrusted machine. The browser API still requires direct secure access to api.openai.com. A successful Site check cannot verify that connection.

## 3. Start only after approving costs

First run while the owner is present. A project key and API access are required. Only use a project and limit the owner approved. A session limit is a best-effort spending control. This example uses 25 US cents. The limit may be exceeded. Provision once only if this profile has no browser. Never create another session to get past a warning, lost receipt or existing hold.

```sh
.venv/bin/python -m creator_access.standby provision instagram --credentials "$KEYS" --limit-cents 25 --live --accept-costs
.venv/bin/python -m creator_access.standby serve instagram --task creator --credentials "$KEYS" --live --accept-costs
```

Leave the service running. It listens on an owner-only Unix socket and makes outbound HTTPS requests. It has no public web port. It reads the original session before pairing and before the sign-in turn. It never creates a replacement. Use a dedicated profile for the intended social account. A signed-in observation cannot prove account identity.

Use **instagram** first, then **threads**, then **tiktok**, independently. Supported tasks are **creator**, **trends** and **threads_reader**. The last is for Threads only. There is no sign-in permission for the read-only morning check. The default website is https://www.instagram.com for Instagram. Add `--apex` to serve only if you saved https://instagram.com. The same distinction applies to Threads and TikTok. A different origin requires owner review. Never broaden the allowlist to get around a redirect.

The optional `--allow-code` flag lets the owner opt into an authenticator key for a particular run. Omit it for the first trial. A matching key can generate future codes. A malicious or compromised host could retain both factors. Leave the option off for independent verification. Password-only sessions pause at 2FA, and unrelated verification methods always require the owner.

### Request from chat with a saved login

This path runs in the separate Agents API session. It requires an approved, running, linked browser host. The setup-only service cannot run a login. A ChatGPT task can ask for a sign-in and read its result. Its original tab stays unchanged.

1. The administrator must review the upgrade to 0.7.0 and verify its published ZIP digest. For one code, the operator can opt the chosen `serve` process into `--linked --owner-code`. Keep all existing isolation, spending and credential controls. On Linux the default service omits `--owner-code`. Only a reviewed service override can add it. Never combine it with `--allow-code`. Older hosts cannot use this feature.
2. In Vault, grant the matching task sign-in help and pairing for one saved login. Enable 2FA help only when needed. Link the host from a trusted terminal and confirm its identity privately. No agent receives credentials or shell access.
3. In the private task, explicitly request one check in the separate browser. The agent follows Hosted checks before using `request_hosted_signin` once with just task and platform. No request should be made on a security hold, pending submission or possible replay. A reference expires in 15 minutes. The task label is supplied by the caller.
4. In **Agent access → Hosted**, match the short reference. Check the linked host, username and exact origin. Select **Use one saved code**, **Ask me in Vault** or keep the default pause. Confirm one paid run and sharing its status and time for up to 15 minutes. **Run once & share status** queues it immediately. Never also call `start_hosted_check` or create a handoff.
5. Keep the original Vault tab open, unlocked and on Hosted. Only a recognized authenticator challenge after a password submission can use the optional code channel. Use the six-digit authenticator code for that account. Never enter a setup key, backup code or SMS here. If you switch apps, unlock the original tab and return to Hosted within the remaining challenge window. The manual form can reopen on the same device and browser profile after you unlock. Automatic delivery needs the original tab open. No retry after an uncertain reply.
6. The agent reads the original receipt with `read_signin_review`. Check status and time. Observed controls cannot establish the account identity. Use **Stop sharing** to revoke that receipt. **Stop** blocks further submissions and cannot recall a sent password. A security prompt, unclear result or origin change requires private review.

The password and two fresh single-use channel keys are sealed to the paired host in a compact JWE. For manual entry the approving device stores a vault-encrypted box with the response keys in IndexedDB. It is bound to the original login and expires with that run, after at most 15 minutes. It is consumed before sending. Expired boxes are cleaned up on return. It never contains a code. Automatic delivery uses memory only. The host authenticates one challenge and receives an encrypted answer, with distinct AES-GCM keys for each direction. Each message binds the host, run, choice, challenge and deadline. The challenge lasts at most 90 seconds, and the host checks the exact session, request, permission and time step before submission. The relay only handles opaque packets. A trusted host still sees the approved password and one code. Use only a host you control. These safeguards do not protect you from a compromised client, host or Site serving malicious code.

## 4. Pair one check

From a second private terminal as the same host user, in the same directory, run the following command.

```sh
.venv/bin/python -m creator_access.standby pair instagram
```

1. Keep the displayed 24-character fingerprint private. It identifies the host's temporary public key. It expires for pairing after 15 minutes. Use the fingerprint from your own terminal only.
2. In [Agent access](https://vault.example.invalid/#access), choose the exact saved website, username and the intended task. Enable sign-in help and one-time pairing. Only enable 2FA help if needed. Save the permission. These steps alone cannot start a sign-in.
3. Open [Hosted](https://vault.example.invalid/#hosted), select **Pair trusted host** and enter the fingerprint. Check the task, username, exact website and deadline. The vault passphrase stays on your device. A sealed copy of just this login goes to the private Site.
4. Choose **Now, without a task** for an attended trial, or **Once, when this task asks** for a single future request. The window is 15 minutes, 1 hour or 8 hours, capped at the parent permission’s expiry. The host has at most 285 seconds for an active sign-in and must finish within the window.
5. Inspect the selections, then confirm only if you authorize API charges. If enabled on both host and permission, **Include authenticator key** remains a separate optional choice. The trusted host can decrypt whatever you include.
6. For a task check, **Copy one-run instructions** only to the intended private task. Clear the clipboard. A task label is self-reported. Anyone with those private references and your authenticated plugin connection could trigger this one check. The ordinary help reference cannot start it. Owner-only immediate checks have no task trigger.
7. Refresh Hosted or open Activity. Stop is available even with the vault locked. Verify the correct account privately in the same browser before relying on a result. A successful run never authorizes engagement.

The task must first check its plugin connection with `read_signin_review` and id `connection_test`. The hosted tools must expose task, platform, run and trigger. The task may read the original check with `read_hosted_check`. Only a matching armed state and explicit authorization permit `start_hosted_check` once. Read-only tasks never call it. There is no need for an agent to open the owner's library or copy any login field.

## 5. Stop and recover

| Situation | Action |
| --- | --- |
| Changed your mind | Choose Hosted → Stop. Revoke or replace a permission to withdraw its outstanding hosted check. Stop before editing or deleting a saved login. Locking the vault, closing the tab or editing a record alone leaves the sealed approval in place. |
| Session or host interruption | Check the original run, then use the status and reconcile commands below. A claimed ticket is erased from the active queue and cannot be delivered twice. A lost delivery, restart or missing heartbeat for two minutes ends the approval. A fresh pairing needs a new decision. |
| Login approval, different website, CAPTCHA, unfamiliar alert or unsupported 2FA | Pause and review the original platform privately. A session may need prior browser-origin approval. The service never approves origin access, account warnings or recovery prompts. |
| Uncertain submission | Do not start another attempt. Inspect the original browser and outstanding action privately. The local ledger blocks a new pairing until the owner reconciles the outcome. |
| Credentials or trusted host compromised | Stop the service. Revoke all permissions, end affected sessions, rotate each exposed credential and replace the authenticator enrollment from a trusted device if the setup key was shared. |

```sh
.venv/bin/python -m creator_access.standby status instagram
.venv/bin/python -m creator_access.standby stop instagram
.venv/bin/python -m creator_access.standby reconcile instagram
.venv/bin/python -m creator_access pending instagram
```

Status reads the local service. Stop ends a waiting slot. During an active turn, use the Site’s Stop button to withdraw the next submission. Reconcile is a read-only lookup of the stored API session when there is no active slot. It never retries a write or clears a security hold. For attended review, use the existing private Creator Access review flow described in README.md with the same checkpoint directory. A submission already sent may take effect after cancellation. Revocation cannot sign out a browser, undo an action or recall a secret from a compromised host.

The Site retains recent status, platform, task, timestamps and opaque identifiers. Expired or interrupted approvals are invalid on access. Cleanup is lazy. Completed history is removed after 30 days on subsequent cleanup. The host stores session references, observations and an operation ledger. The service does not intentionally persist social credentials, enrollment keys or unsealed tickets. No program can promise complete memory erasure or protection from a privileged host administrator.

## Linux services

Use [LINUX.md](LINUX.md) for the isolated Linux installation, offline verification, connection-only service and optional browser service. The two disabled systemd units use the dedicated host runtime. The local commands earlier in this file describe a separate manual terminal installation. Do not mix installations, users or state directories for the same browser.

Read the [Agents API sign-in protocol](https://developers.openai.com/api/docs/guides/agents-api/tools/computer-use#handle-sign-in) and [ChatGPT cloud browser guide](https://help.openai.com/en/articles/20001280-using-cloud-browser-in-chatgpt) for the two separate browser environments.
