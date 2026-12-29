# Decide in the conversation

The card controls one private browser takeover. It never supplies passwords or codes, turns on sync, accepts a security warning, starts a hosted run or posts anything.

## Try it

Ask a connected client to run `preview_handoff_card` with no arguments. The preview's two buttons act locally on a fictional request. Seeing a preview verifies rendering only. It cannot test a private login or write permission.

## One request

The owner finishes sign-in. A card never fills credentials. For a one-time request with no saved rule, prepare the instruction in **Agent guide → Connect a task → Request a manual handoff**. Keep any prior unconfirmed comments frozen. Stop on a warning, a pending submission, possible replay or uncertainty about the current action. [Sign-in and comment rules](operating-guide.md#sign-in-and-comments) apply before requesting help and again before claiming approval.

1. In an authorized, private conversation, ask a connected task for help with one sign-in. The existing checks still apply. Only a confirmed sign-in or two-factor prompt in an authorized browser with private takeover support can lead to a request.
2. Tap **Choose login** on that request's card. Open only your expected HTTPS origin. In Vault, unlock privately and compare the task, site, prompt, time and eight-character reference. Choose the exact saved login.
3. Compare the three groups on the live card with the match code in Vault. Do not trust a code, screenshot or pairing link pasted in chat. Choose **Use chat buttons** only if you trust that client to make this single decision.
4. Return to the same card. Use **Check connection** if needed. Choose **Allow handoff once** or **Decline** within three minutes and before request expiry. A typed reply or a tool confirmation cannot authorize the handoff.
5. Ask the original task to check the receipt. Only a fresh, matching `approved_once` can be claimed, once, within ten minutes. The owner signs in privately. The original browser and all safety checks still apply.

If a client shows only text, loses the card, opens a different browser profile or cannot load the tools, use **Agent access → Requests** on the device with the saved login. Match the same reference and decide there. You can decline a pending request or withdraw an approval before it is claimed. If delivery is uncertain, inspect the existing receipt. Never resubmit or create a replacement.

## Connect a client

| Client | Integration boundary |
| --- | --- |
| [ChatGPT](https://developers.openai.com/plugins/build/chatgpt-ui) | The Site plugin must forward the MCP Apps resource, its metadata and UI tool calls. Test rendering in each client. |
| [Claude](https://support.claude.com/en/articles/13454812-use-interactive-connectors-in-claude) | Interactive connectors support MCP Apps. A separately authenticated connector is required. |
| [Codex](https://learn.chatgpt.com/docs/app-server) | Use an MCP Apps-capable client or the private fallback. Native tool prompts alone cannot sign a choice. |
| [Grok API](https://docs.x.ai/developers/tools/remote-mcp) and custom bots | Remote tools alone do not supply an owner UI. A trusted custom client can use the adapter below. Never give its signing key to a bot. |

The owner-only ChatGPT Site connection does not grant third-party clients access. A self-hosted adapter must authenticate the same owner independently. Strip incoming identity headers and set only a verified local identity. Restrict the agent connection to approved tools. Keep the Site-wide service token out of third-party clients and model context. The three task labels are fixed and self-reported. A label cannot authenticate a bot.

## Custom owner UI

The [portable adapter](../client/card-session.mjs) uses Web Crypto. Run it inside the trusted person's UI, isolated from the model. Pin the owner origin in your own deployment. Keep one instance per exact receipt and authenticated thread. Provide a function that calls the same authenticated MCP server and returns the raw tool result. Its only allowed tool names are `read_handoff_card` and `submit_handoff_choice`. Keep those off the model's tool list.

```js
import { createCardSession } from './client/card-session.mjs'

const card = result.structuredContent.card // pending one-time request
const session = createCardSession(card, trustedVaultOrigin, callAsOwnerUI)
```

| Trusted UI event | Adapter call |
| --- | --- |
| Choose login | Call `await session.begin()` once. Display its public match code and open its URL privately. Keep both out of the transcript. |
| Back from Vault | Call `await session.check()` to get the deadline. Enable decisions only on success. |
| Explicit owner action | Call `await session.decide('allow')` or `await session.decide('decline')` once. Surface uncertainty without retry. |
| Close or change thread | Call `session.stop()` and discard the instance. |

Never dispatch a choice from model text, a webhook, a chat reaction or arbitrary window messages. See the [bundled renderer](../client/chat-widget.js) for the MCP Apps protocol. A compromised host can operate its UI. Use Vault directly if the host is untrusted.

## Storage and checks

Apply `0007_chat_card.sql` after the existing migrations. It adds one nullable column to pending owner requests. The private page binds the public key, a fresh nonce, the opaque login digest, the selected vault revision and a short deadline. The private key stays in memory in the card. The encrypted vault and the TOTP setup key never enter the card. A signed choice covers the original scope, expiry, nonce, deadline and decision. A conditional update rechecks the owner, request, absence of a conflicting rule, authorization and sync revision, consumes the link, then records the decision. Expiration ends authority even if metadata remains until cleanup. An unsynced local edit cannot be observed remotely.

To run the synthetic checks with the existing UI test dependencies, build first and use Node.js 24.

```sh
npm run build
node --test tests/chat-card.test.mjs tests/ui/chat-card.test.mjs
```

These tests use a simulated parent window and SQLite. Gateway identity, availability of resource forwarding and live owner interactions require separate verification.
