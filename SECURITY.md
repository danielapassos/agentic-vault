# Security boundaries

Creator Vault is an experimental reference implementation. Use fictional data, a disposable browser profile and a process with no real keys.

## What to trust

- The preview binds to IPv4 loopback. Every local process can act as its fictional owner. It has no production identity provider. Keep it off public networks and tunnels.
- The Worker assumes an owner-only gateway authenticates the caller, removes any client-supplied `oai-authenticated-user-id` and sets its own verified value. A bare public Worker would trust a spoofable header. This repository includes no deployment or gateway configuration.
- Device encryption cannot defend against malicious replacement JavaScript, a compromised device, browser extensions or control of an unlocked tab. One vault can hold both factors. A stolen setup key can generate future codes. Keep independent recovery options.
- Encrypted sync still exposes timing, size and revision metadata. The client has no independent defense against rollback by a malicious server. Drafts stay in the originating browser.
- The agent’s task label is self-reported. The request reference is a scoped capability. Protect it. Revocation stops future use through the service, but cannot claw back a copied secret, an earlier submission or a browser session.
- Only link a card inside a trusted owner-controlled client. Linking lets the holder of that in-memory key decide one request for up to three minutes. The signature proves possession of the key. It cannot prove the operator's identity, a human click, the original thread or the integrity of a compromised client. Never link a key or follow a card setup URL pasted by an agent. Use [the private fallback](docs/chat-cards.md) when in doubt.
- A trusted companion with an approved handoff can decrypt the selected password and, if separately included, the reusable authenticator setup key. Isolate the companion from agents and their shells. Never give an agent the vault passphrase or service credentials.
- The example relay address is inert. Live code paths in the optional companion can spend funds or submit credentials if separately configured. Never use them to circumvent a security prompt. Stop on ambiguous results and reconcile before any further action.

## Reports

Use GitHub private vulnerability reporting if available, or contact the maintainer privately. Describe the affected version and demonstrate the problem with fictional data. Keep passwords, QR images, signed envelopes, logs containing identifiers and recovery material out of public reports.
