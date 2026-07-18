import { describe, it, expect, vi, afterEach } from "vitest";
import worker from "../src/index";
import { sha256b64url, b64urlEncode } from "../src/crypto";
import type { Env } from "../src/config";

const SECRET = "test-seal-secret-please-change";
const ORIGIN = "https://bridge.example";
const CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const env: Env = { SEAL_SECRET: SECRET };
const readJson = (r: Response): Promise<any> => r.json();

const call = (path: string, init?: RequestInit) =>
  worker.fetch(new Request(`${ORIGIN}${path}`, init), env);

function pkcePair() {
  const verifier = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  return { verifier };
}

afterEach(() => vi.unstubAllGlobals());

describe("routing & infrastructure", () => {
  it("returns 500 when SEAL_SECRET is unset", async () => {
    const res = await worker.fetch(
      new Request(`${ORIGIN}/`),
      {} as Env
    );
    expect(res.status).toBe(500);
  });

  it("answers CORS preflight with 204", async () => {
    const res = await call("/mcp.devin.ai/mcp", { method: "OPTIONS" });
    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-methods")).toContain("POST");
  });

  it("serves a health response at root", async () => {
    const res = await call("/");
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("OK");
  });

  it("404s an unknown non-upstream path", async () => {
    const res = await call("/not-a-host");
    expect(res.status).toBe(404);
  });
});

describe("OAuth discovery documents", () => {
  it("serves protected-resource metadata (RFC 9728 prefix style) bound to the connector", async () => {
    const res = await call("/.well-known/oauth-protected-resource/mcp.devin.ai/mcp");
    expect(res.status).toBe(200);
    const body = await readJson(res);
    expect(body.resource).toBe(`${ORIGIN}/mcp.devin.ai/mcp`);
    expect(body.authorization_servers).toEqual([ORIGIN]);
  });

  it("serves authorization-server metadata", async () => {
    const res = await call("/.well-known/oauth-authorization-server");
    expect(res.status).toBe(200);
    const body = await readJson(res);
    expect(body.token_endpoint).toBe(`${ORIGIN}/token`);
  });

  it("also matches the appended well-known style", async () => {
    const res = await call(
      "/mcp.devin.ai/mcp/.well-known/oauth-protected-resource"
    );
    expect(res.status).toBe(200);
    expect((await readJson(res)).resource).toBe(`${ORIGIN}/mcp.devin.ai/mcp`);
  });
});

describe("full OAuth + proxy flow through the worker", () => {
  it("goes from a 401 challenge all the way to a proxied, key-injected request", async () => {
    // 1. Unauthenticated MCP call is challenged.
    const challenge = await call("/mcp.devin.ai/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
    });
    expect(challenge.status).toBe(401);
    const www = challenge.headers.get("www-authenticate")!;
    expect(www).toContain(
      `${ORIGIN}/.well-known/oauth-protected-resource/mcp.devin.ai/mcp`
    );

    // 2. Follow discovery, then authorize (PKCE).
    const { verifier } = pkcePair();
    const challengeParam = await sha256b64url(verifier);
    const authUrl =
      `/authorize?response_type=code&client_id=devin` +
      `&redirect_uri=${encodeURIComponent(CALLBACK)}` +
      `&code_challenge=${challengeParam}&code_challenge_method=S256` +
      `&state=st8&resource=${encodeURIComponent(`${ORIGIN}/mcp.devin.ai/mcp`)}`;
    const authRes = await call(authUrl, { redirect: "manual" } as RequestInit);
    expect(authRes.status).toBe(302);
    const loc = new URL(authRes.headers.get("location")!);
    expect(loc.searchParams.get("state")).toBe("st8");
    const code = loc.searchParams.get("code")!;

    // 3. Exchange the code; client_secret carries the upstream API key.
    const tokenRes = await call("/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: CALLBACK,
        code_verifier: verifier,
        client_id: "devin",
        client_secret: "sk-devin-XYZ",
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = await readJson(tokenRes);
    const accessToken = tokens.access_token as string;
    const refreshToken = tokens.refresh_token as string;
    expect(accessToken).toBeTruthy();

    // 4. Proxied MCP call: upstream is mocked; assert the injected key.
    const seen: { url: string; auth: string | null }[] = [];
    vi.stubGlobal("fetch", async (url: any, init: any) => {
      seen.push({
        url: String(url),
        auth: (init.headers as Headers).get("authorization"),
      });
      return new Response('{"jsonrpc":"2.0","id":1,"result":{}}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    const proxied = await call("/mcp.devin.ai/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${accessToken}`,
      },
      body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
    });
    expect(proxied.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0].url).toBe("https://mcp.devin.ai/mcp");
    expect(seen[0].auth).toBe("Bearer sk-devin-XYZ");

    // 5. Refresh returns a working new access token.
    const refreshRes = await call("/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: "devin",
        client_secret: "sk-devin-XYZ",
      }).toString(),
    });
    expect(refreshRes.status).toBe(200);
    expect((await readJson(refreshRes)).access_token).toBeTruthy();

    // 6. That access token cannot be replayed against a different upstream.
    const crossUpstream = await call("/other.example.com/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${accessToken}`,
      },
      body: "{}",
    });
    expect(crossUpstream.status).toBe(403);
  });
});
