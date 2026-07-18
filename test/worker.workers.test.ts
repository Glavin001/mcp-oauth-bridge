/// <reference types="@cloudflare/vitest-pool-workers" />
import { SELF, fetchMock } from "cloudflare:test";
import { beforeAll, afterEach, describe, it, expect } from "vitest";
import { sha256b64url, b64urlEncode } from "../src/crypto";

// This suite executes against the ACTUAL workerd runtime (via the Cloudflare
// vitest pool / Miniflare) rather than Node's Web APIs. It is the fidelity
// backstop for the faster Node suite: if workerd handles streaming bodies,
// crypto, or header forwarding differently, these assertions catch it.

const ORIGIN = "https://bridge.example";
const CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const CONN = `${ORIGIN}/mcp.devin.ai/mcp`;

beforeAll(() => {
  fetchMock.activate();
  fetchMock.disableNetConnect();
});
afterEach(() => fetchMock.assertNoPendingInterceptors());

async function authorizeAndMint(apiKey: string): Promise<string> {
  const verifier = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = await sha256b64url(verifier);
  const authUrl =
    `${ORIGIN}/authorize?response_type=code&client_id=devin` +
    `&redirect_uri=${encodeURIComponent(CALLBACK)}` +
    `&code_challenge=${challenge}&code_challenge_method=S256` +
    `&state=s&resource=${encodeURIComponent(CONN)}`;
  const authRes = await SELF.fetch(authUrl, { redirect: "manual" });
  expect(authRes.status).toBe(302);
  const code = new URL(authRes.headers.get("location")!).searchParams.get("code")!;

  const tokenRes = await SELF.fetch(`${ORIGIN}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: verifier,
      client_id: "devin",
      client_secret: apiKey,
    }).toString(),
  });
  expect(tokenRes.status).toBe(200);
  return ((await tokenRes.json()) as any).access_token as string;
}

describe("workerd runtime — discovery & challenge", () => {
  it("challenges an unauthenticated MCP request with WWW-Authenticate", async () => {
    const res = await SELF.fetch(CONN, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
    });
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain(
      "oauth-protected-resource/mcp.devin.ai/mcp"
    );
  });

  it("serves authorization-server metadata", async () => {
    const res = await SELF.fetch(
      `${ORIGIN}/.well-known/oauth-authorization-server`
    );
    expect(res.status).toBe(200);
    expect(((await res.json()) as any).token_endpoint).toBe(`${ORIGIN}/token`);
  });
});

describe("workerd runtime — full proxy flow with a mocked Devin upstream", () => {
  it("injects the real bearer key on the outbound fetch workerd actually makes", async () => {
    const access = await authorizeAndMint("sk-devin-REAL-KEY");

    // Intercept the upstream call the worker will make, and capture its headers.
    let capturedAuth: string | undefined;
    let capturedPath: string | undefined;
    const upstream = fetchMock.get("https://mcp.devin.ai");
    upstream
      .intercept({ path: "/mcp", method: "POST" })
      .reply(200, (opts) => {
        capturedPath = opts.path;
        capturedAuth = (opts.headers as Record<string, string>)["authorization"];
        return JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } });
      });

    const proxied = await SELF.fetch(CONN, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${access}`,
      },
      body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
    });

    expect(proxied.status).toBe(200);
    expect(capturedPath).toBe("/mcp");
    // The client's opaque sealed token was swapped for the real upstream key.
    expect(capturedAuth).toBe("Bearer sk-devin-REAL-KEY");
    expect(((await proxied.json()) as any).result.ok).toBe(true);
  });

  it("relays a streamed SSE response body byte-for-byte", async () => {
    const access = await authorizeAndMint("sk-devin-REAL-KEY");
    const sse = "event: message\ndata: {\"hello\":\"world\"}\n\n";
    fetchMock
      .get("https://mcp.devin.ai")
      .intercept({ path: "/mcp", method: "POST" })
      .reply(200, sse, { headers: { "content-type": "text/event-stream" } });

    const res = await SELF.fetch(CONN, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${access}`,
      },
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    expect(await res.text()).toBe(sse);
  });

  it("rejects a token minted for a different upstream (audience binding) with 403", async () => {
    const access = await authorizeAndMint("sk-devin-REAL-KEY");
    // No interceptor registered: a 403 must be returned BEFORE any upstream fetch.
    const res = await SELF.fetch(`${ORIGIN}/other.example.com/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${access}`,
      },
      body: "{}",
    });
    expect(res.status).toBe(403);
  });
});
