# Private Linux host · Creator Access 0.7.0

The new one-code flow is optional. A private Site release does not update an installed host. Before any upgrade, review the new archive, dependencies, service templates, offline tests, credentials and cost controls. Leave existing services disabled until the owner explicitly approves the live setup. The default template permits no code transfer. See [Request from chat with a saved login](STANDBY.md#request-from-chat-with-a-saved-login) for the optional, per-run authenticator channel. A setup-only link never starts a browser.

> **Source example only.** The public build uses a reserved, non-routable Site address. Use fictional data. The hosted browser paths require separate approval and can incur API charges. Do not enter credentials or install services to run the demo.

**For the owner and the trusted Linux administrator.** A task with Creator Vault access gets narrow tools. It does not get SSH, root, a terminal, a login, a setup key or the ability to grant itself access. Keep the agent computer separate from this machine.

The Site runs the private relay. The Linux service contacts it over outbound HTTPS. No domain, web server, inbound application port, DNS change or browser extension is needed. This package does not rent a server or modify a task. Leave live use off until the owner approves a project, costs and a specific account test.

## Choose a host

Use a fresh private machine under your control. The installer targets a standard CPython 3.11–3.14 on Linux x86_64 or ARM64, glibc 2.34 or later, systemd 252 or later. Debian 12 or 13 and Ubuntu 24.04 are suitable starting points. Verify the actual system version. Use a synchronized clock, encrypted storage and a private administrator channel. Keep public ingress closed. Only administrators should control this host, its secrets, DNS, HTTPS trust and backups.

Install the distribution's Python 3, pip, CA certificates, unzip, util-linux and systemd tools from its trusted repositories. Only the preparation step needs a package registry, and it can use pre-downloaded wheels. The connection service requires HTTPS to vault.example.invalid. The optional browser service also requires api.openai.com. Neither unit uses a proxy by default.

## Verify and prepare

1. Get [Creator Access](https://vault.example.invalid/creator-access.zip) while signed into the private Site as the owner. Transfer the ZIP to the administrator through a private channel. Never make the Site public or transfer the vault itself.
2. Verify the ZIP’s SHA-256 against the owner’s release record before extracting it. An internal manifest detects file changes. It cannot authenticate the publisher on its own.
3. Work in a fresh extraction owned only by the administrator. Review the installer, source and both service units. Run the following as your normal administrator account in the extracted `Creator-Access` folder.

```sh
/usr/bin/python3 -I linux_setup.py check
/usr/bin/python3 -I linux_setup.py prepare
/usr/bin/python3 -I -B -S linux-stage/runtime/host_runner.py check-runtime
```

Preparation downloads 21 version-pinned runtime dependencies and verifies each wheel against `linux-runtime.lock`. It creates `linux-stage` and tests imports and a temporary signature. It does not start a service. For offline preparation, add `--wheel-dir /absolute/path/to/wheels` to the prepare command. It must contain the matching wheels for this machine. A partial, modified or incompatible set stops setup. Do not disable hash verification.

## Install without enabling anything

Run only on a new machine after verifying the download. The installer creates a dedicated non-login system account, a root-owned copy under `/opt/creator-access` and two disabled systemd units. It verifies the runtime again as the service user. It does not replace an existing installation. It never runs pip as root.

```sh
sudo /usr/bin/python3 -I linux_setup.py install
```

Keep the original administrator copy private. If installation stops, inspect the reported step and partial state before continuing. The installer deliberately leaves any existing account, service or data in place.

## Connect without an OpenAI key

Have the owner or an authorized administrator provision the existing Site service credential securely. If it is unavailable, stop here. Do not generate or rotate a Site credential, extract cookies or ask someone to paste a token into chat. The credential is for this private Site only. It cannot act as the signed-in owner.

When authorized, use a trusted local administrative terminal. `seal-site` prompts privately and sends the value to systemd-creds over standard input. It writes only an encrypted system credential. It refuses an existing file. A system administrator controls the machine and can access its credentials. Never grant an agent that role.

```sh
sudo /usr/bin/python3 -I linux_setup.py seal-site
sudo systemctl enable --now creator-link@instagram.service
sudo systemctl is-active creator-link@instagram.service
sudo /usr/bin/python3 -I linux_setup.py host-id --platform instagram
```

The setup service loads only the Site credential. It cannot start a paid browser, accept a login or generate verification codes. Wait for the service to start before requesting its ID. The ID is a public fingerprint with the prefix `CVH-`. Read it in the original administrator terminal. Never trust an ID copied from chat, a website or another task.

1. As the owner, open [Agent access → Hosted](https://vault.example.invalid/#hosted), expand **Link a host**, and enter that ID. Check the platform, task and short identifier.
2. **Connected for setup** means the Site verified a signed signal from this machine. Verify the last-seen time changes after about 25 seconds and a refresh. The link lasts up to 30 days. After 90 seconds without an update, treat availability as unknown. A disconnected machine cannot prove that a social login expired.
3. To test the control that a task sees, choose **Give a task access**. Start with **Read status only** and one hour. Choose **Create private instructions**, then **Copy host status check**. Paste into the corresponding private task. The test should return `host_status` and `link_only` with a recent timestamp. No second tool or account is needed for that read.
4. Choose **Remove access**. Re-reading the same private receipt should return `missing`. Sharing again creates a different receipt. Leave access off when you do not need it.
5. For other platforms, use `threads` or `tiktok` in the service name and host-id command. Each platform has independent keys, status and approvals. The supplied services are scoped to Creator engagement. Running a different task requires a deliberate service configuration and a new host ID. Never map the observation-only task to an active role.

### What an agent can manage

| Owner decision | Agent authority | Limits |
| --- | --- | --- |
| Give a task access | Read host availability and last contact | 1 hour, 24 hours or 7 days, capped by the host link |
| Also prepare once | Request a temporary public key for review | One request within one hour, with an existing matching login permission |
| Once, when this task asks | Trigger a separately approved browser check | One run, up to 8 hours, subject to the host and permission lifetime |
| Let this task stop this check if I ask | Withdraw remaining steps of that run | Explicit stop instruction for the original run only |
| Share status with a task | Read the one result and its timestamp | Up to 24 hours within the underlying permission |

Each agent needs its own approved Creator Vault tool connection. A task label does not prove its identity. Someone with your authenticated plugin and the private instructions could use the corresponding right. Copy only inside the intended task. Never put references in links, messages to others, task reports or screenshots. Clear the clipboard after use.

If a task lacks an advertised tool, use **Check a task’s connection** to compare the available fields. A status check can work through `read_signin_review` alone. If a different tool is missing, stop that operation. A task must never replace a missing capability with shell or vault access. The Site cannot enable an app inside a scheduled task.

## Optional browser service, only after a separate decision

**Do not run this section during setup.** An external login and API costs need independent authorization. No API key is included. No session is created by installing or starting the link service. The separate Agents API browser cannot sign into a ChatGPT task’s existing cloud browser. See [STANDBY.md](STANDBY.md) for identity, browser approvals, budgets and failure handling.

1. The administrator must provision the isolated project credential through their approved secret manager as `/etc/credstore.encrypted/creator-openai-key` with the systemd credential name `openai-key`. Keep both system credentials root-owned and encrypted. Do not store social passwords, the vault passphrase, authenticator keys or recovery codes here.
2. After cost approval, stop and disable the connection-only unit for this platform. Check for an existing browser checkpoint before provisioning. Create **one** budget-limited session only on a fresh profile using the same service identity, state location, credential names and agreed spending limit. A session spending limit is best-effort. A new session may need owner intervention at the first origin or login challenge.
3. The example below is for a trusted administrator. `LIMIT_CENTS` is an approved integer cost limit. There is no default. If the command fails or times out, reconcile the existing session before considering another. Never repeat an uncertain creation.

```sh
sudo systemctl disable --now creator-link@instagram.service
sudo systemd-run --wait --pipe --collect --unit=creator-provision-instagram \
  --property=User=creator-access --property=Group=creator-access \
  --property=StateDirectory=creator-access --property=StateDirectoryMode=0700 \
  --property=UMask=0077 --property=LimitCORE=0 --property=NoNewPrivileges=yes \
  --property=LoadCredentialEncrypted=site-token:/etc/credstore.encrypted/creator-site-token \
  --property=LoadCredentialEncrypted=openai-key:/etc/credstore.encrypted/creator-openai-key \
  /usr/bin/python3 -I -B -S /opt/creator-access/host_runner.py \
  --state-dir /var/lib/creator-access provision instagram \
  --limit-cents "${LIMIT_CENTS:?Set an approved limit first}" --live --accept-costs
```

4. Only after confirming the session exists and the owner approves enabling it, the administrator creates a root-owned, empty `/etc/creator-access/instagram.live-approved` marker. The marker is a local deployment safeguard, never a substitute for approval. Start the original profile. The browser unit uses the same host ID as the setup unit. It never provisions a replacement.

```sh
sudo install -d -m 0700 /etc/creator-access
sudo install -m 0600 /dev/null /etc/creator-access/instagram.live-approved
sudo systemctl enable --now creator-standby@instagram.service
```

5. In Hosted, refresh. **Host online** means the service is available to prepare a key. An account status still requires a dedicated check. Unlock the original login, add the exact task and account under Permissions, and allow sign-in help and one-time pairing. **Prepare** requests an ephemeral public key. Verify the host, exact site including www, login, time window and cost before authorizing. For a first attended run, choose **Now, without a task**. Leave authenticator sharing off. An approval prompt, verification challenge, hold or warning needs private review.
6. An agent must never open the owner UI. Give it only the intended copied instructions. A run can be read or started only in a context with matching installed tools. If missing, no substitution is authorized.
7. The setup profile and browser profile conflict for each platform. Do not run two copies. Power loss drops in-memory pairing keys. A fresh host or new browser cannot recover them. Keep encrypted state and the local machine identity private.

## Stop and recover

* **Remove access** ends the host status receipt and unused preparation request. It leaves separate one-run checks intact. **Stop sharing** ends one result receipt. **Unlink and stop** also withdraws the remaining steps of checks explicitly paired through that link. Manually paired checks are separate. Use **Stop** or **Revoke all permissions** when needed. None of these controls signs out the browser or reverses a completed submission.
* To stop a machine profile, use `sudo systemctl disable --now creator-standby@instagram.service creator-link@instagram.service`. Stop active checks in the Site first. An administrator should also remove the live approval marker from service before retirement. Do not delete the private state directory to clear a warning or a pending action.
* For private checks, use `sudo systemctl is-active creator-link@instagram.service` or the applicable browser unit. Avoid copying journals or service settings into a task. Treat unknown submissions as unresolved. Review the original browser, never a new one.
* For a runtime upgrade, first block new work, stop both services and back up the encrypted state privately. Prepare a clean, reviewed build. The installer supports fresh installations only. An administrator can stage a replacement on a separate fresh host. Link the new host once and reapprove work from scratch after reconciliation. Never copy an active pairing or duplicate a running service.

## Trust boundaries and references

This build has offline integration coverage and no independent audit. The host necessarily receives the selected credential during an approved sign-in. A compromised host could retain it. Keep authenticator sharing disabled to retain an independent second factor. Start with synthetic logins.

See [systemd credential loading](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Credentials), [systemd-creds](https://man7.org/linux/man-pages/man1/systemd-creds.1.html), [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/) and [OpenAI browser sign-in](https://developers.openai.com/api/docs/guides/agents-api/tools/computer-use#handle-sign-in).
