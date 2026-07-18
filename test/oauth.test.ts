import { describe, it, expect } from "vitest";
import {
  handleAuthorize,
  handleToken,
  authServerMetadata,
  protectedResourceMetadata,
  corsHeaders,
} from "../src/oauth";
import { seal, unseal, sha256b64url } from "../src/crypto";
import type { Env } from "../src/config";

const SECRET = "test-seal-secret-please-change";
const env: Env = { SEAL_SECRET: SECRET };
const readJson = (r: Response): Promise<any> => r.json();
const CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const CONN = "https://bridge.example/mcp.devin.ai/mcp";

function authorizeUrl(overrides: Record<string, string | null> = {}): URL {
  const base: Record<string, string> = {
    response_type: "code",
    client_id: "devin",
    redirect_uri: CALLBACK,
    code_challenge: "challenge-placeholder",
    code_challenge_method: "S256",
    state: "xyz",
    resource: CONN,
  };
  const u = new URL("https://bridge.example/authorize");
  for (const [k, v] of Object.entries({ ...base, ...overrides })) {
    if (v !== null) u.searchParams.set(k, v);
  }
  return u;
}

function tokenReq(
  body: Record<string, string>,
  headers: Record<string, string> = {}
): Request {
  return new Request("https://bridge.example/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body).toString(),
  });
}

/** Mint a valid authorization code the way /authorize would. */
async function makeCode(
  fields: Partial<{ cc: string; ru: string; ci: string; up: string; exp: number }> = {}
) {
  return seal(SECRET, {
    typ: "code",
    cc: fields.cc ?? (await sha256b64url("verifier-123")),
    ru: fields.ru ?? CALLBACK,
    ci: fields.ci ?? "devin",
    up: fields.up ?? "mcp.devin.ai/mcp",
    exp: fields.exp ?? Math.floor(Date.now() / 1000) + 120,
  });
}

describe("metadata documents", () => {
  it("advertises the expected authorization-server surface", () => {
    const m = authServerMetadata("https://bridge.example");
    expect(m.issuer).toBe("https://bridge.example");
    expect(m.authorization_endpoint).toBe("https://bridge.example/authorize");
    expect(m.token_endpoint).toBe("https://bridge.example/token");
    expect(m.code_challenge_methods_supported).toEqual(["S256"]);
    expect(m.grant_types_supported).toContain("authorization_code");
    expect(m.grant_types_supported).toContain("refresh_token");
    // Crucially, NO DCR endpoint is advertised.
    expect((m as any).registration_endpoint).toBeUndefined();
  });

  it("binds the protected-resource doc to the connector URL", () => {
    const m = protectedResourceMetadata("https://bridge.example", CONN);
    expect(m.resource).toBe(CONN);
    expect(m.authorization_servers).toEqual(["https://bridge.example"]);
  });

  it("emits permissive CORS for browser clients", () => {
    const h = corsHeaders();
    expect(h["Access-Control-Allow-Origin"]).toBe("*");
    expect(h["Access-Control-Expose-Headers"]).toContain("WWW-Authenticate");
  });
});

describe("/authorize", () => {
  it("issues a PKCE-bound code and redirects to the callback", async () => {
    const cc = await sha256b64url("verifier-123");
    const res = await handleAuthorize(authorizeUrl({ code_challenge: cc }), env);
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe(CALLBACK);
    expect(loc.searchParams.get("state")).toBe("xyz");
    const code = loc.searchParams.get("code")!;
    const sealed = await unseal<any>(SECRET, code);
    expect(sealed.typ).toBe("code");
    expect(sealed.cc).toBe(cc);
    expect(sealed.up).toBe("mcp.devin.ai/mcp");
    expect(sealed.ru).toBe(CALLBACK);
  });

  it("accepts Claude Code loopback redirects on any port", async () => {
    const loop = "http://localhost:49152/callback";
    const res = await handleAuthorize(authorizeUrl({ redirect_uri: loop }), env);
    expect(res.status).toBe(302);
    expect(res.headers.get("location")!.startsWith(loop)).toBe(true);
  });

  it("rejects an unknown redirect_uri with 400 (open-redirect guard)", async () => {
    const res = await handleAuthorize(
      authorizeUrl({ redirect_uri: "https://evil.example/steal" }),
      env
    );
    expect(res.status).toBe(400);
  });

  it("rejects non-S256 PKCE by redirecting with an error", async () => {
    const res = await handleAuthorize(
      authorizeUrl({ code_challenge_method: "plain" }),
      env
    );
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("location")!);
    expect(loc.searchParams.get("error")).toBe("invalid_request");
  });

  it("rejects a missing code_challenge", async () => {
    const res = await handleAuthorize(authorizeUrl({ code_challenge: null }), env);
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get("location")!).searchParams.get("error")).toBe(
      "invalid_request"
    );
  });

  it("rejects a missing/invalid resource with invalid_target", async () => {
    const res = await handleAuthorize(authorizeUrl({ resource: null }), env);
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get("location")!).searchParams.get("error")).toBe(
      "invalid_target"
    );
  });
});

describe("/token — authorization_code grant", () => {
  it("mints access + refresh tokens carrying the client_secret as the upstream key", async () => {
    const code = await makeCode();
    const res = await handleToken(
      tokenReq({
        grant_type: "authorization_code",
        code,
        redirect_uri: CALLBACK,
        code_verifier: "verifier-123",
        client_id: "devin",
        client_secret: "sk-upstream-key",
      }),
      env
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await readJson(res);
    expect(body.token_type).toBe("Bearer");
    expect(body.expires_in).toBe(3600);
    const access = await unseal<any>(SECRET, body.access_token);
    expect(access.typ).toBe("access");
    expect(access.sec).toBe("sk-upstream-key");
    expect(access.up).toBe("mcp.devin.ai/mcp");
    const refresh = await unseal<any>(SECRET, body.refresh_token);
    expect(refresh.typ).toBe("refresh");
    expect(refresh.sec).toBe("sk-upstream-key");
  });

  it("accepts client credentials via HTTP Basic auth", async () => {
    const code = await makeCode();
    const basic = btoa("devin:sk-basic-key");
    const res = await handleToken(
      tokenReq(
        {
          grant_type: "authorization_code",
          code,
          redirect_uri: CALLBACK,
          code_verifier: "verifier-123",
        },
        { Authorization: `Basic ${basic}` }
      ),
      env
    );
    expect(res.status).toBe(200);
    const access = await unseal<any>(SECRET, (await readJson(res)).access_token);
    expect(access.sec).toBe("sk-basic-key");
  });

  it("rejects a tampered/undecodable code", async () => {
    const res = await handleToken(
      tokenReq({
        grant_type: "authorization_code",
        code: "not-a-real-sealed-code",
        redirect_uri: CALLBACK,
        code_verifier: "verifier-123",
        client_secret: "k",
      }),
      env
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error).toBe("invalid_grant");
  });

  it("rejects an expired code", async () => {
    const code = await makeCode({ exp: Math.floor(Date.now() / 1000) - 5 });
    const res = await handleToken(
      tokenReq({
        grant_type: "authorization_code",
        code,
        redirect_uri: CALLBACK,
        code_verifier: "verifier-123",
        client_secret: "k",
      }),
      env
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error_description).toMatch(/expired/);
  });

  it("rejects a redirect_uri that differs from /authorize", async () => {
    const code = await makeCode({ ru: CALLBACK });
    const res = await handleToken(
      tokenReq({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://localhost:1/other",
        code_verifier: "verifier-123",
        client_secret: "k",
      }),
      env
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error_description).toMatch(/redirect_uri/);
  });

  it("rejects a bad PKCE verifier", async () => {
    const code = await makeCode();
    const res = await handleToken(
      tokenReq({
        grant_type: "authorization_code",
        code,
        redirect_uri: CALLBACK,
        code_verifier: "wrong-verifier",
        client_secret: "k",
      }),
      env
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error_description).toMatch(/PKCE/);
  });

  it("rejects a missing client_secret (the API key) with invalid_client", async () => {
    const code = await makeCode();
    const res = await handleToken(
      tokenReq({
        grant_type: "authorization_code",
        code,
        redirect_uri: CALLBACK,
        code_verifier: "verifier-123",
        client_id: "devin",
      }),
      env
    );
    expect(res.status).toBe(401);
    expect((await readJson(res)).error).toBe("invalid_client");
  });
});

describe("/token — refresh_token grant", () => {
  async function makeRefresh(sec = "sk-old", exp = Math.floor(Date.now() / 1000) + 1000) {
    return seal(SECRET, { typ: "refresh", up: "mcp.devin.ai/mcp", sec, ci: "devin", exp });
  }

  it("prefers a freshly re-sent secret over the sealed one", async () => {
    const rt = await makeRefresh("sk-old");
    const res = await handleToken(
      tokenReq({ grant_type: "refresh_token", refresh_token: rt, client_secret: "sk-new" }),
      env
    );
    expect(res.status).toBe(200);
    const access = await unseal<any>(SECRET, (await readJson(res)).access_token);
    expect(access.sec).toBe("sk-new");
  });

  it("falls back to the sealed secret when none is re-sent", async () => {
    const rt = await makeRefresh("sk-old");
    const res = await handleToken(
      tokenReq({ grant_type: "refresh_token", refresh_token: rt }),
      env
    );
    expect(res.status).toBe(200);
    const access = await unseal<any>(SECRET, (await readJson(res)).access_token);
    expect(access.sec).toBe("sk-old");
  });

  it("rejects an expired refresh token", async () => {
    const rt = await makeRefresh("sk-old", Math.floor(Date.now() / 1000) - 5);
    const res = await handleToken(
      tokenReq({ grant_type: "refresh_token", refresh_token: rt, client_secret: "k" }),
      env
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error).toBe("invalid_grant");
  });

  it("rejects a refresh with no secret sealed and none re-sent", async () => {
    const rt = await seal(SECRET, {
      typ: "refresh",
      up: "mcp.devin.ai/mcp",
      sec: "",
      ci: "devin",
      exp: Math.floor(Date.now() / 1000) + 1000,
    });
    const res = await handleToken(
      tokenReq({ grant_type: "refresh_token", refresh_token: rt }),
      env
    );
    expect(res.status).toBe(401);
    expect((await readJson(res)).error).toBe("invalid_client");
  });

  it("rejects presenting an access token as a refresh token", async () => {
    const access = await seal(SECRET, {
      typ: "access",
      up: "mcp.devin.ai/mcp",
      sec: "k",
      ci: "devin",
      exp: Math.floor(Date.now() / 1000) + 1000,
    });
    const res = await handleToken(
      tokenReq({ grant_type: "refresh_token", refresh_token: access, client_secret: "k" }),
      env
    );
    expect(res.status).toBe(400);
  });
});

describe("/token — grant validation", () => {
  it("rejects an unsupported grant_type", async () => {
    const res = await handleToken(
      tokenReq({ grant_type: "password", username: "a", password: "b" }),
      env
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error).toBe("unsupported_grant_type");
  });
});
