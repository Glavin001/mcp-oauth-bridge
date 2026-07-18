import {
  Env,
  parseUpstreamFromPath,
  upstreamAllowed,
  hostLooksInternal,
  ipInAnthropicRange,
} from "./config";
import { unseal } from "./crypto";
import { corsHeaders } from "./oauth";

// Headers we must not copy verbatim between hops.
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

/** Parse "Name=Value;Name2=Value2" (from the non-secret client_id) into headers. */
function parseExtraHeaders(clientId: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!clientId || !clientId.includes("=")) return out;
  for (const part of clientId.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) {
      const k = part.slice(0, i).trim();
      const v = part.slice(i + 1).trim();
      if (k && v) out[k] = v;
    }
  }
  return out;
}

export async function handleProxy(
  req: Request,
  url: URL,
  env: Env
): Promise<Response> {
  const wwwAuthHeaders = () => ({
    "WWW-Authenticate": `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource${url.pathname}"`,
    ...corsHeaders(),
  });

  const unauthorized = (desc: string) =>
    new Response(JSON.stringify({ error: "invalid_token", error_description: desc }), {
      status: 401,
      headers: { "Content-Type": "application/json", ...wwwAuthHeaders() },
    });

  const auth = req.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return unauthorized("missing bearer token");

  const sealed = await unseal<any>(env.SEAL_SECRET, auth.slice(7));
  if (!sealed || sealed.typ !== "access") return unauthorized("invalid token");
  if (sealed.exp < Math.floor(Date.now() / 1000)) return unauthorized("token expired");

  const up = parseUpstreamFromPath(url.pathname);
  if (!up)
    return new Response("bad upstream path", { status: 400, headers: corsHeaders() });

  // Audience binding: the token must have been minted for THIS upstream.
  if (sealed.up !== `${up.host}${up.path}`) {
    return new Response(
      JSON.stringify({ error: "invalid_token", error_description: "audience mismatch" }),
      { status: 403, headers: { "Content-Type": "application/json", ...corsHeaders() } }
    );
  }

  // SSRF / abuse guards.
  if (hostLooksInternal(up.host))
    return new Response("blocked upstream", { status: 403, headers: corsHeaders() });
  if (!upstreamAllowed(up.host, env))
    return new Response("upstream not allowed", { status: 403, headers: corsHeaders() });
  if ((env.RESTRICT_TO_ANTHROPIC_EGRESS || "").toLowerCase() === "true") {
    const ip = req.headers.get("CF-Connecting-IP") || "";
    if (!ipInAnthropicRange(ip))
      return new Response("forbidden origin", { status: 403, headers: corsHeaders() });
  }

  const upstreamUrl = `https://${up.host}${up.path}${url.search}`;

  // Build upstream headers: copy client's (minus hop-by-hop + its Authorization),
  // then inject the real key and any extra headers.
  const headers = new Headers();
  for (const [k, v] of req.headers) {
    const lk = k.toLowerCase();
    if (!HOP_BY_HOP.has(lk) && lk !== "authorization") headers.set(k, v);
  }
  headers.set("Authorization", `Bearer ${sealed.sec}`);
  for (const [k, v] of Object.entries(parseExtraHeaders(sealed.ci || "")))
    headers.set(k, v);

  const init: RequestInit = { method: req.method, headers };
  if (req.method !== "GET" && req.method !== "HEAD") {
    init.body = req.body;
    // Required by the Workers runtime when streaming a request body.
    (init as any).duplex = "half";
  }

  const upstreamResp = await fetch(upstreamUrl, init);

  // Relay status + headers, streaming the body as-is (SSE-safe).
  const respHeaders = new Headers();
  for (const [k, v] of upstreamResp.headers) {
    if (!HOP_BY_HOP.has(k.toLowerCase())) respHeaders.set(k, v);
  }
  for (const [k, v] of Object.entries(corsHeaders())) respHeaders.set(k, v);

  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    statusText: upstreamResp.statusText,
    headers: respHeaders,
  });
}
