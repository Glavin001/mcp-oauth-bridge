# mcp-oauth-bridge

A stateless Cloudflare Worker that lets **Claude web** (and any OAuth-only MCP
client) connect to MCP servers that authenticate with a **static bearer token /
API key**.

It speaks OAuth 2.1 on the client-facing side and injects `Authorization:
Bearer <api-key>` on the upstream side. The upstream key is supplied through the
OAuth **Client Secret** field, sealed (AES-256-GCM) into the access/refresh
tokens the proxy issues, and unwrapped on each request. The proxy therefore
**stores nothing** — no database, no KV, no per-service config.

## One-line pitch

OAuth-to-bearer bridge for MCP: stateless, no IdP, no database, one generic
Worker for all services.

## How it works

The connector URL you give Claude encodes the upstream in its path:

```
https://<your-worker-domain>/<upstream-host>/<upstream-path>
# e.g. https://mcp-oauth-bridge.<you>.workers.dev/mcp.devin.ai/mcp
```

1. Claude discovers the OAuth endpoints via the `.well-known` documents.
2. `/authorize` auto-approves and seals a PKCE-bound authorization code.
3. `/token` receives the Client Secret (= the upstream API key), verifies PKCE,
   and seals the key into encrypted access + refresh tokens.
4. Each MCP request replays the access token; the proxy unseals it, swaps in
   `Authorization: Bearer <real key>`, and forwards to the upstream.

See the implementation plan for the full sequence and design rationale.

## Testing

Two tiers, both runnable in CI without any live server or real API key:

- **`npm test`** — fast Node suite (66 assertions across crypto, config, the
  `/authorize` + `/token` handlers, the proxy, and the full flow through
  `worker.fetch`). `npm run test:coverage` adds a v8 report (~99% statements).
- **`npm run test:workers`** — runs the *same worker inside the real `workerd`
  runtime* (the engine `wrangler dev` and production both use), via Cloudflare's
  vitest pool / Miniflare. Outbound fetch is intercepted in-runtime, so it
  verifies upstream key injection and SSE passthrough on workerd itself. This is
  the fidelity backstop for the Node suite.
- **`npm run test:all`** — both tiers.
- **`test/e2e.sh`** — drives a running worker (`wrangler dev` or deployed) with
  `curl` for a real, over-the-wire smoke test (needs an upstream API key).

`wrangler dev` runs the Worker on that same local `workerd` runtime, so local
behavior matches production.

## Quick start

```bash
npm install
npm run typecheck
npm run test:all

# generate and set the seal secret (once)
python3 -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode())" \
  | npx wrangler secret put SEAL_SECRET

# local dev: put the same value in .dev.vars (gitignored)
echo "SEAL_SECRET=<paste>" > .dev.vars
npm run dev

# full OAuth + proxy flow via curl (needs bash, curl, python3, jq)
BASE=http://localhost:8787 UPSTREAM=mcp.devin.ai/mcp KEY='<api-key>' ./test/e2e.sh

# deploy
npm run deploy
```

## Configuration

| Name | Type | Required | Default | Purpose |
|---|---|---|---|---|
| `SEAL_SECRET` | secret | **yes** | — | Key used to encrypt/decrypt all issued tokens. Rotating it invalidates every token. |
| `ALLOWED_UPSTREAM_HOSTS` | var | no | empty | Comma-separated host allowlist. Empty allows any public host (fine for a private/solo deploy; set it before sharing). |
| `ACCESS_TTL_SECONDS` | var | no | `3600` | Access-token lifetime. |
| `REFRESH_TTL_SECONDS` | var | no | `2592000` | Refresh-token lifetime (30 days). |
| `RESTRICT_TO_ANTHROPIC_EGRESS` | var | no | `false` | When `true`, only accept MCP traffic whose `CF-Connecting-IP` is in `160.79.104.0/21`. |

## Connecting it in Claude web

1. Settings → Connectors → **Add custom connector**.
2. **URL:** `https://<your-worker>/mcp.devin.ai/mcp`.
3. Advanced settings:
   - **OAuth Client ID:** a label (e.g. `devin`), or `Name=Value;Name2=Value2`
     to inject extra non-secret upstream headers. **Never put the API key here.**
   - **OAuth Client Secret:** the upstream **API key**. This is swapped in as
     `Authorization: Bearer`.
4. **Add**, then **Connect**. No login screen appears — that's expected.

## Trust model

Your key is custodied by (a) Anthropic, which stores the Client Secret and the
sealed tokens, and (b) this Worker's memory during each request. This is the
*same* surface as the official request-headers beta (Anthropic stores the
header there too). The Worker adds no at-rest storage of its own.

Revocation is coarse by design (stateless): rotate the **upstream** API key
(best), or rotate the Worker's `SEAL_SECRET` to invalidate **all** issued
tokens at once. There is no per-token revocation.

## Security notes

- The API key only ever travels in the Client Secret / `client_secret`, reaching
  only `/token`. It is never logged, never placed in a URL.
- PKCE (`S256`) is mandatory at `/authorize`.
- Access tokens are audience-bound to a single upstream.
- SSRF guard blocks localhost / RFC 1918 / link-local / metadata hosts.
- `/authorize` only redirects to Claude's callback or loopback.
- Upstreams are always dialed over HTTPS.

Lock down before sharing a public Worker URL: set `ALLOWED_UPSTREAM_HOSTS` and
consider `RESTRICT_TO_ANTHROPIC_EGRESS=true`.
