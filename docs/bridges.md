# Sign-in bridges

The owner can try both paths in **Settings → Test sign-in bridges** or at `/#bridges`. Neither test needs a saved login, a host, a live account, API access or a Vault request. The page opens on the device where you visit it. Use your own trusted device.

| Goal | Path | What you can verify |
| --- | --- | --- |
| Use the original chat session | **This chat → Test encrypted file** | Vault can build and reopen a fictional KeePass database. You can check that your password manager reads it. |
| Try encrypted delivery | **Separate browser → Test one-use delivery** | A temporary local recipient opens the sample. The local check rejects tampering, expiry, a different site and reuse. |
| Check the installed companion | **Separate browser → Test with your own computer** | The actual offline Creator Access demo can decrypt the Studio sample and match two fields. |

## Phone AutoFill

1. Choose **Test encrypted file**, then **Save sample .kdbx**. Open the sample in a trusted KeePass-compatible app. The displayed practice password is public. The file contains only a sample for `studio.example`. Never use it on a real site.
2. If you already use a supported password manager for the account, skip the copy. Otherwise, on your own device unlock a passphrase vault, open a saved Instagram, Threads or TikTok login and choose **Phone AutoFill**. Verify the website and username. Re-enter your vault passphrase and choose a separate strong file password. Confirm, encrypt and save. A device-protected legacy vault needs conversion before this option appears.
3. Open the file privately in your chosen app. On iPhone, use **Settings → General → AutoFill & Passwords** to enable an appropriate provider. For example, follow [KeePassium’s setup](https://support.keepassium.com/kb/autofill-setup-ios/). Opening a file does not register Creator Vault as a system provider.
4. Only when [ChatGPT offers its own secure form](https://learn.chatgpt.com/docs/browser), verify the destination and select the right login yourself. Availability varies by browser and device. Stop if no supported form appears or you see a warning. A remote screen alone cannot prove AutoFill works.

A real file is a **lasting, independent copy**. Anyone who obtains it and its file password can read the exported login. Vault cannot revoke it, update it, or delete cloud backups of it. Choose storage deliberately. Remove additional copies you no longer need and rotate credentials at the service if a copy is exposed. Never upload either file or send its password, a setup key or a code to an agent.

The original worker verifies the vault passphrase locally. One message port carries the exact site, username, password and new file password to a disposable writer. It creates one KDBX 4 entry with AES-KDF, reopens its own output and returns encrypted bytes. It never opens a user-supplied database. There is no authenticator seed, code, vault key or history in the export. The owner can cancel before download. Locking, leaving the page, changing the saved revision or timing out discards the prepared download. Both workers rely on a trustworthy client, device and deployment.

## Creator Access

Use a trusted local terminal with the [companion dependencies](../companion/source/README.md) installed. In the companion directory run `python -m creator_access autofill-demo`. Never use a live flag for this test.

1. Check the terminal says `https://studio.example`. Choose the public `.cvpair` created by that terminal and type its 12-character fingerprint in Vault. Reject unsolicited pairing files.
2. Choose **Prepare sample .cvfill**, then **Save sample .cvfill**. Return the file only to that same offline demo. The demo prints a match without submitting anything.
3. On expiry or mismatch, discard the sample. The test never pairs a live host. A real [Agents API sign-in](https://developers.openai.com/api/docs/guides/agents-api/tools/computer-use#handle-sign-in) is a separate operation in a different browser. It needs explicit approval for the exact run and its cost. It can submit credentials and spend funds.

## For connected agents

`get_signin_bridges({})` returns static choices after Site identity checks. It reads no vault or review store. It cannot detect a form, select a saved login, create a request, prove identity or authorize a sign-in. Only show the private owner link to its owner. The owner handles files outside the conversation. A manual handoff remains a separate choice. Never retry a spent approval, switch paths to bypass a hold or infer posting rights.
