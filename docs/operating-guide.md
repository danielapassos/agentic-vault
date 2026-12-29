# Creator Vault operating guide

> This is reference material for a separately secured, owner-only installation. The local preview simulates the identity gateway. Use fictional logins only. The public sample has no live Site or deployment manifest. See the [quick start](../README.md) before trying the example.

A private password library, authenticator, agent guide, owner request inbox and separate fictional simulation. The Site optionally stores an encrypted vault and can seal one selected login for an independently run Creator Access companion. The Site makes no paid calls and changes no scheduled tasks. Test with fictional logins first. The implementation has not undergone an independent security review.

## Passwords and codes

Open **Passwords → Add password**. You can also use the direct links `/#add` and `/#code`. On first use, set up encryption before entering any login. In the editor, select **Add verification code**. A saved login has **Set up verification code**. Use **Codes → Add code** to start with a setup key. Attach a setup key to an existing login or save it independently. The generator accepts Base32 or compatible otpauth TOTP URIs with SHA-1, six digits and 30-second steps. Choose or paste an authenticator QR image. The native barcode reader is tried first when available. The fallback runs the pinned jsQR decoder on local pixels in a short-lived worker. Use a single cropped QR code in a PNG, WebP or JPEG file up to 6 MB and 16 megapixels. Confirm a generated code on the account’s setup screen to finish linking it. No email, SMS, push approval or recovery-code enrollment is supported.

A new vault requires a unique vault passphrase of at least 15 characters. The encrypted empty vault is saved before the first entry. There is no passphrase prompt over a completed login. New device credential registration is disabled in code and in Permissions Policy. Existing v3/v4 device-protected profiles can verify with the original authenticator and explicitly convert to a local passphrase. A local conversion performs a decrypt-and-compare check before committing and keeps sync off. There is no recovery server. Lock manually or after five minutes idle. Hiding the tab immediately locks normal views. During an edit or initial passphrase setup, switching apps covers the form and masks passwords while the original five-minute idle deadline continues. A covered editor still has an active session in memory. The clipboard, screenshots and QR source files are outside the lock boundary.

### Local drafts

Every changed login form starts an encrypted IndexedDB draft, even when a field is invalid or partly typed. Look for the confirmation before leaving the page. On Cancel or Escape choose **Keep editing**, **Finish later** or **Discard changes**. Use **Resume draft** after unlocking this browser. Drafts are recoverable for one hour after the latest edit. Expired ciphertext is pruned on the next draft scan. A suspended or closed tab cannot perform background cleanup. A forced shutdown before a write completes can lose the most recent changes. Browser storage eviction removes drafts along with local vault data. The initial vault passphrase is never part of a draft.

Drafts share the active vault’s non-exportable AES-GCM key with independent random nonces and purpose-specific authenticated data covering the opaque ID, version and expiry. Each draft stores the partial edit plus a check of the original record inside the ciphertext. An edit to a changed record is offered as a separate new entry. Each write compares the current draft version. Committing a login and consuming its specific draft are one transaction. Drafts never participate in sync, exports or plugin tools. Finish edits before switching an old device-protected vault to a new passphrase.

**Settings → Export encrypted backup** re-encrypts a snapshot under its own passphrase. **Verify backup** checks it without replacing any data. In a fresh browser profile choose **Restore encrypted backup** with the file and its passphrase. Re-export after edits. The v1 format is compatible with the offline Creator Vault file manager. Existing encrypted files remain valid after any change or deletion. Keep an independent account recovery method and store the backup passphrase separately.

### Storage boundary

- IndexedDB holds a revision ID, encrypted vault, encrypted local drafts and optional public credential identifier and PRF input. A Site identity hash partitions browser storage by owner. Updates check the revision transactionally. Conflicting writes close the older view.
- A browser worker uses AES-256-GCM with fresh nonces. PBKDF2-HMAC-SHA256, a random 16-byte salt and 600,000 iterations derive a non-exportable key from the passphrase or high-entropy PRF result. The parent receives account metadata, requested values and encrypted files. A shared unlock point for passwords and codes exposes both if the vault is compromised.
- The library uses a hash-based content security policy. Its two same-origin network destinations are the encrypted sync route and an owner review endpoint. The latter accepts fixed task categories, decisions and opaque references only. No agent tool can read credentials or sync data. The pages share one origin. Trust in the Site deployment, browser, extensions, OS and anyone able to control an unlocked session remains necessary. This cannot defend against hostile replacement code or a compromised device.
- Opening the private Site requires connectivity. Code generation and encryption run locally. Browser eviction, clearing site data or losing a device can remove access. No iCloud sync, automatic import or cross-origin form filling is provided.

## Encrypted sync

When the owner asks about device sync, the agent can call `get_sync_link` with no arguments. Ask for permission in that same private conversation and show the link once. The tool returns a fixed owner destination. It cannot discover a vault, transfer it, detect a successful sync or authorize access. Only the owner opens the link on trusted personal devices. Never enter a vault passphrase in an agent browser.

The `/#sync` route opens setup on the original device. A new profile first asks whether a copy exists under this Site identity. The server returns one boolean. If the copy is absent, finish setup in the original browser and choose **Check again** on the new device. A missing copy says nothing about the passphrase.

On an unlocked vault, choose **Settings → Encrypted sync → Set up → Turn on sync**. A device-only vault is re-encrypted using the new vault passphrase and locked. The cloud copy is optional. A fresh browser with the same Site account can choose **Open synced vault** and enter the passphrase. Sync does not run while locked.

- Only the authenticated owner can use the POST endpoint. The Site stores one sealed v1 snapshot with a salt, nonce, opaque revision and timestamp, keyed by a hash of the scoped Site identity. The app never sends the vault passphrase to the sync endpoint.
- Writes are conditional on the last observed revision. A repeated identical upload returns the same receipt. After an offline save, the client keeps its local pending copy. If edits conflict, sync stops. Export a local backup, then choose whether to retain the local copy separately or accept the remote copy. There is no automatic record merge or history.
- Removing the shared record leaves every local copy intact. Previously downloaded files, active browser sessions and exported approvals remain independent. A malicious service could replay old ciphertext or deliver changed JavaScript. This version offers no independent rollback detection.

## Owner-controlled companion

The owner-only **/creator-access.zip** route serves a fixed source release and README. Try the offline exercise described at **/guide#autofill**. The vault worker seals exactly one selected login to a short-lived public request with compact JWE. The companion receives a password and, only if separately selected, a reusable TOTP setup key. It can decrypt them. Trust the host and keep it separate from agents. Stop the companion to cancel a pending grant.

The CLI requires explicit live opt-in, project access, costs and a known Agents API session for any real sign-in. It waits for one authorized turn and matches structured authentication requests to that session and exact origin. Never send secrets to a model. Review security decisions privately. This leaves ChatGPT browser tasks and existing engagement approvals unchanged.

To update the bundled source, use Python 3.11+ and run `python3 scripts/pack-companion.py companion/source`. Only allowlisted sources, tests and installation instructions are included. No operator files or environment values belong in a release. After the Site build and DOM dependency installation, run `PYTHONPATH=. python /absolute/site/path/tests/interop.py` from the extracted companion with the tested dependencies installed. This tests the actual vault-to-companion handoff with synthetic data and a mocked SDK transport.

## One-run hosted checks

The private **/#hosted** pane and **/guide#standby** are separate from the manual file workflow. The companion release includes the optional service, deployment template and STANDBY.md. Nothing runs by default. The service transport depends on the Site staying owner-private. The Site service credential is consumed by Sites dispatch and grants no owner identity. The agent cannot arm or read a login via MCP.

The host creates one ephemeral key bound to a single native origin, task and session. The owner compares a 96-bit fingerprint in the private vault. The worker seals one login. The server accepts compact JWE only. SQL checks the current matching permission and confirms cost acknowledgement before arming. The agent gets a different per-run trigger via the owner. Possession plus the authenticated plugin connection is the authority, since a task label is not independent identity. No automated origin decisions. Only the opt-in authenticator method can transfer a reusable seed. The host must be trusted with it.

The private host presents a per-pairing proof on every request. A D1 transaction claims and erases the sealed ticket at most once. Stop or permission replacement invalidates a running lease. The host checks authorization before the new browser turn and each form submission. A two-minute gap or time limit closes the slot on access. Cleanup of completed entries after 30 days is lazy. Session state and no-retry checkpoints stay on the host. Changing the local vault alone does not revoke a previously sealed copy. Never switch this Site to public access.

After building the Site, run both tests/interop.py and tests/interop-standby.py from the companion source directory with PYTHONPATH=. and its tested dependencies. The latter drives the owner UI, WebCrypto worker, SQL and plugin tools, trusted host and SDK on mocked transports. No live social service or API is part of either test.

## Agent access and sign-in requests

### Choose the route before requesting approval

- If the original session already shows the intended account, keep it. Never create an approval just to check the session.
- For automatic sign-in from Vault in a chat browser, report unavailable and stop. The read-only connection test reports `currentBrowser.vaultAutofill=false`. A separate companion cannot fill this browser.
- For a fresh login with a supported device password manager, the owner may use **Use the browser’s secure form** at `/guide#secure-form`. The original task must independently allow the browser’s own private form for that site. Follow its instructions. Only the owner selects and verifies the login. If the form is unavailable, stop without falling back to a manual takeover. The instructions never open a site, make a request or verify host support.
- For a manual Vault handoff, first confirm the owner wants to complete sign-in personally. Keep any existing flow and every original restriction. Never offer a second path after denial, expiry or an uncertain result. An existing private takeover stays with the owner until control returns. Recheck the same profile only within the original scope.


### Sign-in and comments

For a single request, use **Agent guide → Connect a task → Ask once in chat**. Choose the task and website and copy the instruction to that private conversation. This creates no rule, sends no request and grants no approval. Only the owner can decide the specific request. Keep sign-in and posting outcomes separate.

| Situation | Response |
| --- | --- |
| A previous comment lacks a receipt, its attempt has ended and it cannot replay | Keep that comment unresolved. A separate owner-authorized login or 2FA prompt can follow the sign-in procedure. |
| A pending submit, an automatic retry, a combined sign-in and send flow or uncertainty about replay | Stop the sign-in request. Never repeat the action to test it. |
| Device recognition, CAPTCHA, account restriction, unsafe site or a current warning | Pause for the owner. After the specific alert is resolved, recheck the authorized native page. A generic approval cannot clear the warning. |
| Status-only task or browser with no secure private takeover | Report the limitation without requesting access. |

No sign-in decision grants permission to post, reply, like, message or resend a comment. Verify each unknown outcome independently in the original task if authorized. Preserve all hosted execution, cost, pairing and revocation checks. Vault never sees the browser's posting history. The calling task must classify the current prompt and prevent replay.

### One sign-in

1. Require explicit owner permission in the original private task, an authorized browser that supports private takeover, the complete guide and a confirmed login or authenticator prompt. Never use a one-time request for a status check, to bypass an existing rule or during a warning, hold, refusal or uncertainty about access. Keep all unresolved submissions blocked except for the narrow separation described above.
2. Where no rule was issued, call `request_one_time_handoff` once with the exact task, platform and signal. Show only the short reference and the Requests link in this conversation. Keep the full receipt private. The request waits up to 15 minutes. Task names are self-reported.
3. The owner compares the task, site, prompt and reference, selects the correct local account, confirms the match and chooses **Allow handoff once**. Decline anything unfamiliar. The owner can withdraw this approval until claimed.
4. On the original connection, use `read_signin_review` with the original receipt. For a matching `approved_once` only, recheck the same session, prompt, all stop conditions and replay risk, then call `claim_one_time_handoff` once with the exact same fields and id. Only a fresh matching `handoff` permits offering private takeover. The approval expires after 10 minutes. Never retry. The owner completes sign-in privately.
5. A claim can succeed once. It cannot prove a takeover occurred, attest to the chat's identity, clear a hold, create a saved rule, enable sync or unlock any credentials. After the owner returns, check the actual browser within the task’s scope.

For [chat cards](chat-cards.md), use **Choose login** in the original card. Match the request and the card code in Vault. **Use chat buttons** links one decision to that card for up to three minutes. Return to it to allow the handoff or decline. No real request is needed to try `preview_handoff_card`.

The private review store keeps the task and prompt categories, owner digest, opaque ID, timestamps, decision and an account digest on approval. Requests appear for up to 48 hours and old rows are pruned on later requests. Approving a one-time handoff cannot prepare an export or trigger a companion.

### Saved permissions

The owner controls permissions at **/#access** or **Agent access** on a supported saved login. Sign-in help, two-factor help and optional one-use companion pairing are independent choices. Pairing requires sign-in help. A code-only login can have 2FA help without saving a password. Each grant selects one login, one task and an expiry of 1, 8, 24, 168 or 720 hours. Up to 48 current rules are supported. The observation-only sign-in check remains excluded. The Site never creates or edits scheduled tasks. Use **/guide#requests** for a read-only connection test. A connection on another device or chat cannot prove a scheduled task has permission to call any particular tool.

**Copy task instructions** only to the intended private task. The task gets a limited request reference, which is usable by anyone with the same authenticated plugin connection who knows it and the matching categories. Task labels are self-reported. Keep the reference private and replace the rule if the reference is exposed. The reference cannot unlock the library, prove which automation called the plugin, approve a decision or retrieve a password or code. The vault passphrase never belongs in an agent environment.

The owner-only browser derives a binding from the partition, encrypted random record identifier, exact origin and username. Only the opaque binding is sent to the owner endpoint when granting or approving a matched request, together with the enumerated scope and request metadata. It is independent of the password and TOTP key. A separate derived account identifier lets an unlocked browser match a rule to a local or synced login. The DB stores a digest of the task reference and that account identifier. This control depends on Site authentication and trusted owner-side code. It cannot defend against someone who controls an unlocked device, malicious Site code, or someone impersonating the owner at the Site layer. Never allow an agent to control the unlocked library. Keep the Site owner-only.

**request_signin_review** requires exactly task, platform, signal and permission. Its atomic write checks the owner, active reference, exact scope and permitted signal and deduplicates by grant. **read_signin_review** accepts only a receipt ID or the fixed connection_test selector, which checks the review schema and returns the expected request fields without reading or creating any records. Compare requiredFields with the calling task’s available tool schema. A three-field client cannot issue a request. Read availability, schema compatibility, authorization to write and observed sign-in are separate results. No plugin endpoint can list permissions or requests, approve a prompt, read credentials or submit a login. A generic task label cannot submit a request. Older pending requests without an active rule stay inert. A read result with credentialAccess false and signInVerified false never implies a user has signed in.

**/#requests** opens the inbox for a pending request. Open **Agent requests** manually to see recent decisions. The owner compares the short receipt to the original task, checks the matching saved login and chooses whether to allow a private takeover for up to 10 minutes. Declines and withdrawals suppress requests for the remaining request window with a 10-minute minimum cooldown. Pending requests expire after 12 hours or earlier at grant expiry. The owner can also explicitly approve a separately paired Creator Access session when permitted. This request-based path seals only the matching username and password for one sign-in within 15 minutes of acceptance. The independent owner-initiated **Agent autofill** path has separate options.

**Edit**, **Revoke** and **Revoke all** invalidate old request references, including outstanding reviews and active handoff signals. Replacement requires copying new instructions. Revoke old grants when changing a login name or website, deleting a login or switching vaults. The changed login cannot approve existing requests. An existing signed-in session or exported companion approval cannot be recalled by changing a grant. To cancel a pending exported approval, stop the companion.

The inbox shows up to 48 recent records within 48 hours. The Activity view includes up to 80 recent events from the past 30 days. On the next successful grant operation, old reviews and permissions outside the retention window are pruned. The service can retain inactive records longer if there is no subsequent grant. Activity excludes raw bindings, request handles, URLs, free text, usernames, passwords and verification data. Only a matching unlocked vault adds the account label locally.

## Agent guide

The private **/guide** page, **/guide.md** and **get_agent_guide** tool share one reference. Its warning picker and **review_access_warning** accept only an enumerated platform and signal. Guidance is read-only and needs no vault unlock or agent request session. Neither tool inspects accounts, decides security prompts or changes other tasks.

For a bounded copy, use **get_agent_guide_section** with `{"section":"index"}`. Each call accepts one listed ID and returns one private, static JSON text item. This tool has no database or browser access. Read `safety` first. Read the whole chapter for the intended action, every chapter in `requires` and the applicable chapters in `requiresWhen`.

| Chapter | Condition for the current task | Also read |
|---|---|---|
| `connections` | `confirmed_signin_prompt` — a confirmed login or second-factor prompt | `handoff` |
| `handoff` | `vault_review` — considering or using a Vault review | `requests` |
| `autofill` | `hosted_execution` — considering or performing a hosted check | `standby` |

Apply the same rules to each added chapter. For a fixed task and version, visit each chapter once. For example, `requests` already requires `handoff`. Reassess conditions when the task or observed prompt changes. Conditions are local reading decisions. Never send them to the tool or treat them as authorization. Only the owner may perform steps marked **Owner only**. Agents must leave machine administration to the owner or designated administrator.

Keep one content `version`. Begin every chapter at part 1 and compare `section`, `chapter`, `part`, `parts`, `priorParts` and `next` with the ordered index. Each `end` is `END_PAGE <version> <section> <part>/<parts>`. It marks the end of that page alone. Even the last page can be fetched directly. The server cannot tell whether a client read earlier pages. On unclear conditions, truncation, missing parts, unavailable guidance or any mismatch, stop the affected action and report the gap.

Check `bodyBytes` and `bodySha256` against the exact UTF-8 bytes of the decoded body. A retained footer can survive a middle omission. For `pageSha256`, omit only that top-level field, recursively sort object keys, preserve array order and hash the compact UTF-8 JSON using SHA-256. This covers the rules, version, prerequisites, conditions, navigation, body and end marker. The hashes alone cannot authenticate the sender.

The build preserves whole instructions and limits each serialized MCP result to 5,120 UTF-8 bytes, excluding the transport envelope. It fails on oversized instructions or responses. The complete Markdown can be reconstructed by joining the listed bodies in index order with two line feeds, excluding the index itself.

### Offline guide verification

The public build retains all 23 page IDs. The example origin and companion ZIP change the guide digest. Use the matching index and pin and discard older cached pages. The offline reader takes a map of decoded replies by ID and a separate task description. Supply one exact `operation`, the initial `section` and explicit boolean `conditions` whenever required. The intended operation comes from the original task. Never infer it from a page, a reference or the first lookup. Send only `section` to the guide tool.

```js
import {verifyGuideSelection} from './scripts/verify-guide.mjs';

const pageIds = verifyGuideSelection(repliesById, {
  operation: 'hosted_execution',
  section: 'connections',
  conditions: {hosted_execution: true, confirmed_signin_prompt: false}
});
```

This example checks reading for hosted execution even though the first lookup was Connections. It requires both Hosted checks pages, all of their prerequisites, Connections, the index and safety. An incomplete selection throws. The return value lists verified page IDs in index order. It confers no authority, accepts no cost and cannot prove anyone read the pages. Existing approvals, explicit one-run instructions, cost acceptance, security stops, revocation and non-retry requirements always apply independently.

| Intended operation | Mandatory starting chapters | Additional required facts |
|---|---|---|
| `connection_test` | start, tools, requests, host-access, standby | Standalone check only. Supply `vault_review: false` for the handoff prerequisite. |
| `native_inspection` | connections, platforms, warnings, report | State whether a prompt is confirmed. A confirmed prompt also requires a Vault review decision. |
| `warning_review` | warnings, tools | Guidance only |
| `independent_handoff` | connections, handoff | Confirmed prompt, Vault review false |
| `vault_review` | connections, requests | Confirmed prompt and Vault review true |
| `review_status` | requests | Vault review true |
| `studio_simulation` | tools | Fictional Studio reference |
| `host_status`, `host_preparation` | host-access | Separate operations |
| `hosted_status`, `hosted_stop` | standby, including host-access | Separate operations |
| `hosted_execution` | standby | Hosted execution true |
| `owner_autofill` | autofill | Hosted execution false |
| `owner_vault`, `owner_sync`, `linux_setup` | vault, sync or linux respectively | Owner or designated administrator as labeled |

For a standalone connection test, `requests` describes the request fields, `host-access` covers host management and `standby` lists the hosted tool fields. Read those chapters for compatibility only. The sole connection check is `read_signin_review` with `id=connection_test`. Report review-store read access and tool compatibility separately, then stop. Reading the instructions grants no access to request, pair, start, stop or sign in.

Each selection adds the initial chapter, all parts and all applicable dependencies. Each encountered `requiresWhen` entry requires a local decision, including on an unrelated lookup. Stop on unknown conditions, missing decisions, inconsistent intent or a version mismatch. If circumstances change, reassess the task and verify again.

The bundled `scripts/guide-index.json` contains one reviewed version, the index page hash and ordered chapter rows. Each row starts with the chapter ID followed by its page hashes in order. Its SHA-256 pin in the reader covers compact UTF-8 `JSON.stringify(manifest)` with the reviewed property order. The reader verifies actual index membership and checks every supplied page, including surplus pages, against this snapshot. A new release requires independent review of the current manifest and its digest. Never derive trust from incoming replies.

The one-shot function requires every page anew. For a bounded in-memory cache, `createGuideVerifier(loadCurrent)` returns an object with `verify(repliesById, task)`. Only a trusted caller supplies the synchronous source of `{manifest, digest}` at construction. The reader checks that source before each selection, drops cached pages on errors and version changes, and rejects same-version replacements and retired versions within that reader. No task decisions are cached. A fresh process still depends on a trusted current release. Secure distribution, cross-process rollback protection and live ChatGPT client enforcement remain outside this offline implementation.

## Fictional agent checks

Open **/agents** through Settings for the optional fictional Studio simulation. The Site-scoped owner identity protects data operations. Enabling requests uses a separate password for the encrypted signing key. One-use challenges prove possession to the server. The database stores pseudonymous identity, verification and encrypted key material, short-lived session hashes and limited request metadata. The plugin’s **request_studio_check** and **read_studio_result** tools handle fictional checks. WebMCP registration on this page is separate and browser-dependent.

1. Select **Enable for 15 min**. Use a separate approval password. Keep the requests tab open.
2. Match a pending request ID to the agent’s ID. Approve once or decline. A decision is valid for up to two minutes. Use the originating channel to read its result.
3. Pause or lock to stop accepting requests. The same owner can read plugin receipts for up to 24 hours. Browser tool receipts clear on pause or lock. No successful simulation establishes a live social login.

## Build and checks

Use Node.js 24, Python 3.11+ and Bash. Run `npm run build` then `npm test`. The build assembles worker/index.js from the service and client sources. The Worker uses the DB binding and ordered migrations under drizzle.

For separate DOM and IndexedDB tests run `npm --prefix tests/ui ci --ignore-scripts` then `npm --prefix tests/ui test`. These development-only dependencies are excluded from deployment. Tests use fictional inputs, worker threads, simulated passkeys and temporary in-memory data. Device support, visual rendering, extension behavior and security require independent live validation.
