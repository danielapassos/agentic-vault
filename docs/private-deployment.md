# Private deployment

Use one installation per owner. The [MIT license](../LICENSE) covers the source code. Keep the running vault, database and backups private.

## Build

Run `npm run build` from the repository root using the [listed prerequisites](../README.md#reproduce-a-missed-instruction). The build produces a Worker module at `dist/server/index.js` and ordered database migrations in `dist/drizzle/`. Use a dedicated D1 database bound as `DB`. Keep test and live storage separate.

The development server simulates the owner and uses an in-memory database. Keep it on loopback. The repository omits deployment manifests, account credentials and a standalone identity gateway.

## Set your own address

The public source uses `https://vault.example.invalid/`. In your **private** checkout, set `ownerHome` in `worker/reviews.js` to your fixed HTTPS origin with a trailing slash. Replace the matching example origin in `client/guide-data.js` and `scripts/handbook.mjs` for your private guide. [Review and pin the guide](reviewing-the-guide.md) again before release. Leave the optional relay disabled unless separately secured.

Use a plain origin without a user name, password, token, query or fragment. Never derive it from an incoming host header. The agent can offer the owner `/#sync` or `/#requests`. These links carry no authority. Keep your personal address, project ID, deployment credentials and backups out of public commits.

## ChatGPT Sites

1. Create a private, server-backed [Site](https://help.openai.com/en/articles/20001339-creating-and-using-chatgpt-sites). Use **Just me** where available. Check the audience and editors. If you cannot restrict the Site to the intended owner, stop.
2. In the private Site source, configure its own project ID and D1 binding in `.openai/hosting.json`. Package the Worker and migrations together. Enable the Site MCP capability only if you need the agent tools.
3. Keep Sites authentication in front of every entry point. The vault uses the Site-scoped owner ID. A new Site has a different identity and storage, even with the same email.

## Cloudflare Workers

1. Protect production, preview and alternate hostnames with [Cloudflare Access](https://developers.cloudflare.com/workers/configuration/cloudflare-access/) or disable them. Allow only your account and require MFA. Enforce HTTPS and deny anonymous traffic.
2. Add a server-side adapter before the Worker. [Verify the Access JWT](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/), including its signature, issuer, audience and expiry. Require the expected human owner. Strip incoming `oai-authenticated-*` headers and set `oai-authenticated-user-id` from the verified, stable owner identity. Reject an absent or mismatched identity. Never trust a browser-supplied user ID.
3. Bind [D1](https://developers.cloudflare.com/d1/worker-api/) as `DB` and apply the migrations in [journal order](../drizzle/meta/_journal.json). Keep direct access to the inner Worker closed. The adapter and Access policy are required additions for this host.

## Verify before use

- Test with fictional entries. A signed-out visitor and a different account must be unable to read the vault, sync data or issue tool calls. Check every route, including `/mcp` and `/api/*`.
- Keep `/api/standby-host` blocked unless you separately configure and review the optional companion's service authentication. Never treat a service token as a human owner. The sample's example URLs are inert.
- Keep credentials, setup keys and request bodies out of logs, source control and issue reports. Review the [security boundaries](../SECURITY.md) and test an encrypted backup restore in an empty profile.
- [Enable encrypted sync](../README.md#sync-your-devices) on the original browser first. A missing cloud copy means no saved snapshot was found for that Site identity. Leave existing local copies intact if they differ.

An agent request does not require a copy of the vault. Check the task and account before approving. A [hosted browser run](operating-guide.md#one-run-hosted-checks) requires separate authorization and acceptance of API costs.
