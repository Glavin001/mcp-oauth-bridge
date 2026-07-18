import { describe, it, expect, vi, afterEach } from "vitest";
import { handleProxy } from "../src/proxy";
import { seal } from "../src/crypto";
import type { Env } from "../src/config";

const SECRET = "test-seal-secret-please-change";
const now = () => Math.floor(Date.now() / 1000);
const readJson = (r: Response): Promise<any> => r.json();

function baseEnv(overrides: Partial<Env> = {}): Env {
  return { SEAL_SECRET: SECRET, ...overrides };
}

async function accessToken(
  fields: Partial<{ up: string; sec: string; ci: string; exp: number; typ: string }> = {}
) {
  return seal(SECRET, {
    typ: fields.typ ?? "access",
    up: fields.up ?? "mcp.devin.ai/mcp",
    sec: fields.sec ?? "sk-real-upstream-key",
    ci: fields.ci ?? "",
    exp: fields.exp ?? now() + 3600,
  });
}

function proxyReq(
  path: string,
  token: string | null,
  extraHeaders: Record<string, string> = {},
  method = "POST"
): { req: Request; url: URL } {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    ...extraHeaders,
  };
  if (token) headers["authorization"] = `Bearer ${token}`;
  const req = new Request(`https://bridge.example${path}`, {
    method,
    headers,
    body: method === "GET" ? undefined : "{}",
  });
  return { req, url: new URL(req.url) };
}

/** Stub the global fetch used to reach the upstream; capture what it received. */
function stubUpstream(
  response: Response = new Response('{"ok":true}', {
    status: 200,
    headers: { "content-type": "application/json", "mcp-session-id": "srv-1" },
  })
) {
  const calls: { url: string; init: any }[] = [];
  vi.stubGlobal("fetch", async (url: any, init: any) => {
    calls.push({ url: String(url), init });
    return response;
  });
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("handleProxy — authentication", () => {
  it("401s with a WWW-Authenticate resource pointer when no bearer is present", async () => {
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", null);
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain(
      "oauth-protected-resource/mcp.devin.ai/mcp"
    );
  });

  it("401s on a token that does not unseal", async () => {
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", "garbage-token");
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(401);
  });

  it("401s when a non-access token (e.g. a refresh token) is replayed as bearer", async () => {
    const token = await accessToken({ typ: "refresh" });
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token);
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(401);
  });

  it("401s on an expired access token", async () => {
    const token = await accessToken({ exp: now() - 10 });
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token);
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(401);
  });
});

describe("handleProxy — audience binding & guards", () => {
  it("403s when the token's audience does not match the requested upstream", async () => {
    const token = await accessToken({ up: "mcp.devin.ai/mcp" });
    const { req, url } = proxyReq("/other.example.com/mcp", token);
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(403);
    expect((await readJson(res)).error_description).toBe("audience mismatch");
  });

  it("403s (SSRF guard) for an internal upstream even with a matching token", async () => {
    const token = await accessToken({ up: "10.0.0.5/mcp" });
    const { req, url } = proxyReq("/10.0.0.5/mcp", token);
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(403);
  });

  it("403s when the upstream host is not in a configured allowlist", async () => {
    const token = await accessToken({ up: "evil.example.com/mcp" });
    const { req, url } = proxyReq("/evil.example.com/mcp", token);
    const res = await handleProxy(
      req,
      url,
      baseEnv({ ALLOWED_UPSTREAM_HOSTS: "mcp.devin.ai" })
    );
    expect(res.status).toBe(403);
  });

  it("allows an allowlisted host to proceed to the upstream", async () => {
    const calls = stubUpstream();
    const token = await accessToken({ up: "mcp.devin.ai/mcp" });
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token);
    const res = await handleProxy(
      req,
      url,
      baseEnv({ ALLOWED_UPSTREAM_HOSTS: "mcp.devin.ai" })
    );
    expect(res.status).toBe(200);
    expect(calls).toHaveLength(1);
  });

  it("enforces the Anthropic egress range when RESTRICT_TO_ANTHROPIC_EGRESS=true", async () => {
    const token = await accessToken();
    const outside = proxyReq("/mcp.devin.ai/mcp", token, {
      "CF-Connecting-IP": "8.8.8.8",
    });
    const denied = await handleProxy(
      outside.req,
      outside.url,
      baseEnv({ RESTRICT_TO_ANTHROPIC_EGRESS: "true" })
    );
    expect(denied.status).toBe(403);

    const calls = stubUpstream();
    const inside = proxyReq("/mcp.devin.ai/mcp", await accessToken(), {
      "CF-Connecting-IP": "160.79.104.10",
    });
    const allowed = await handleProxy(
      inside.req,
      inside.url,
      baseEnv({ RESTRICT_TO_ANTHROPIC_EGRESS: "true" })
    );
    expect(allowed.status).toBe(200);
    expect(calls).toHaveLength(1);
  });
});

describe("handleProxy — forwarding", () => {
  it("injects the real key, dials HTTPS, and strips the client's Authorization", async () => {
    const calls = stubUpstream();
    const token = await accessToken({ sec: "sk-real-upstream-key" });
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token, {
      "mcp-session-id": "client-session",
    });
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(200);

    expect(calls[0].url).toBe("https://mcp.devin.ai/mcp");
    const sent = calls[0].init.headers as Headers;
    expect(sent.get("authorization")).toBe("Bearer sk-real-upstream-key");
    // The client's own session header is forwarded through.
    expect(sent.get("mcp-session-id")).toBe("client-session");
    // Hop-by-hop headers must not be forwarded.
    expect(sent.get("host")).toBeNull();
  });

  it("preserves the upstream query string", async () => {
    const calls = stubUpstream();
    const token = await accessToken();
    const { req, url } = proxyReq("/mcp.devin.ai/mcp?foo=bar&baz=1", token);
    await handleProxy(req, url, baseEnv());
    expect(calls[0].url).toBe("https://mcp.devin.ai/mcp?foo=bar&baz=1");
  });

  it("injects extra non-secret headers encoded in the client_id", async () => {
    const calls = stubUpstream();
    const token = await accessToken({ ci: "X-Org-Id=org_123;X-Extra=hello" });
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token);
    await handleProxy(req, url, baseEnv());
    const sent = calls[0].init.headers as Headers;
    expect(sent.get("x-org-id")).toBe("org_123");
    expect(sent.get("x-extra")).toBe("hello");
  });

  it("relays the upstream status, body and headers (SSE-safe passthrough)", async () => {
    stubUpstream(
      new Response("event: message\ndata: hi\n\n", {
        status: 201,
        headers: { "content-type": "text/event-stream", "mcp-session-id": "srv-9" },
      })
    );
    const token = await accessToken();
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token);
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(201);
    expect(res.headers.get("content-type")).toBe("text/event-stream");
    expect(res.headers.get("mcp-session-id")).toBe("srv-9");
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    expect(await res.text()).toContain("data: hi");
  });

  it("forwards GET requests (SSE stream opening) without a body", async () => {
    const calls = stubUpstream();
    const token = await accessToken();
    const { req, url } = proxyReq("/mcp.devin.ai/mcp", token, {}, "GET");
    const res = await handleProxy(req, url, baseEnv());
    expect(res.status).toBe(200);
    expect(calls[0].init.method).toBe("GET");
    expect(calls[0].init.body).toBeUndefined();
  });
});
