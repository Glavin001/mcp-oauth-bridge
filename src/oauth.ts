import { Env, parseUpstreamFromPath } from "./config";
import { seal, unseal, sha256b64url, timingSafeEqual } from "./crypto";

const CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback";
export const SCOPES = ["mcp"];

export function corsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
    "Access-Control-Allow-Headers":
      "Authorization,Content-Type,Mcp-Session-Id,Mcp-Protocol-Version,Last-Event-ID",
    "Access-Control-Expose-Headers": "Mcp-Session-Id,WWW-Authenticate",
    "Access-Control-Max-Age": "86400",
  };
}

function json(obj: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders(), ...extra },
  });
}

// ---- Discovery documents -------------------------------------------------

export function protectedResourceMetadata(origin: string, resource: string) {
  return {
    resource,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
  };
}

export function authServerMetadata(origin: string) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/authorize`,
    token_endpoint: `${origin}/token`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    // We deliberately do NOT advertise a registration_endpoint (no DCR):
    // the user supplies static client credentials via the connector form.
    token_endpoint_auth_methods_supported: [
      "client_secret_post",
      "client_secret_basic",
      "none",
    ],
    scopes_supported: SCOPES,
  };
}

// ---- /authorize ----------------------------------------------------------

function isAllowedRedirect(uri: string): boolean {
  if (uri === CLAUDE_CALLBACK) return true;
  try {
    const u = new URL(uri);
    // Claude Code uses a loopback redirect on an ephemeral port; port is ignored.
    if (
      (u.hostname === "localhost" || u.hostname === "127.0.0.1") &&
      (u.protocol === "http:" || u.protocol === "https:")
    )
      return true;
  } catch {
    /* fallthrough */
  }
  return false;
}

function redirectError(
  redirectUri: string,
  state: string,
  error: string,
  desc: string
): Response {
  const u = new URL(redirectUri);
  u.searchParams.set("error", error);
  u.searchParams.set("error_description", desc);
  if (state) u.searchParams.set("state", state);
  return Response.redirect(u.toString(), 302);
}

export async function handleAuthorize(url: URL, env: Env): Promise<Response> {
  const p = url.searchParams;
  const clientId = p.get("client_id") || "";
  const redirectUri = p.get("redirect_uri") || "";
  const state = p.get("state") || "";
  const codeChallenge = p.get("code_challenge") || "";
  const method = p.get("code_challenge_method") || "";
  const resource = p.get("resource") || "";

  if (!redirectUri || !isAllowedRedirect(redirectUri)) {
    return new Response("invalid redirect_uri", {
      status: 400,
      headers: corsHeaders(),
    });
  }
  if (!codeChallenge || method !== "S256") {
    return redirectError(redirectUri, state, "invalid_request", "PKCE S256 required");
  }

  // Determine the upstream target from the OAuth resource indicator.
  let upstream: { host: string; path: string } | null = null;
  if (resource) {
    try {
      upstream = parseUpstreamFromPath(new URL(resource).pathname);
    } catch {
      /* ignore */
    }
  }
  if (!upstream) {
    return redirectError(
      redirectUri,
      state,
      "invalid_target",
      "missing or invalid resource parameter"
    );
  }

  const code = await seal(env.SEAL_SECRET, {
    typ: "code",
    cc: codeChallenge,
    ru: redirectUri,
    ci: clientId,
    up: `${upstream.host}${upstream.path}`,
    exp: Math.floor(Date.now() / 1000) + 120, // 2 minutes
  });

  const back = new URL(redirectUri);
  back.searchParams.set("code", code);
  if (state) back.searchParams.set("state", state);
  return Response.redirect(back.toString(), 302);
}

// ---- /token --------------------------------------------------------------

function basicToBytes(s: string): Uint8Array {
  const bin = atob(s); // HTTP Basic uses standard base64
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function readClientCreds(
  req: Request,
  body: URLSearchParams
): { id: string; secret: string } {
  const auth = req.headers.get("Authorization") || "";
  if (auth.startsWith("Basic ")) {
    try {
      const raw = new TextDecoder().decode(basicToBytes(auth.slice(6)));
      const i = raw.indexOf(":");
      if (i >= 0) {
        return {
          id: decodeURIComponent(raw.slice(0, i)),
          secret: decodeURIComponent(raw.slice(i + 1)),
        };
      }
    } catch {
      /* fallthrough to body */
    }
  }
  return {
    id: body.get("client_id") || "",
    secret: body.get("client_secret") || "",
  };
}

async function mintTokens(
  env: Env,
  up: string,
  creds: { id: string; secret: string }
): Promise<Response> {
  const accessTtl = parseInt(env.ACCESS_TTL_SECONDS || "3600", 10);
  const refreshTtl = parseInt(env.REFRESH_TTL_SECONDS || "2592000", 10);
  const now = Math.floor(Date.now() / 1000);

  const access = await seal(env.SEAL_SECRET, {
    typ: "access",
    up,
    sec: creds.secret,
    ci: creds.id,
    exp: now + accessTtl,
  });
  const refresh = await seal(env.SEAL_SECRET, {
    typ: "refresh",
    up,
    sec: creds.secret,
    ci: creds.id,
    exp: now + refreshTtl,
  });

  return json(
    {
      access_token: access,
      token_type: "Bearer",
      expires_in: accessTtl,
      refresh_token: refresh,
      scope: SCOPES.join(" "),
    },
    200,
    { "Cache-Control": "no-store" }
  );
}

export async function handleToken(req: Request, env: Env): Promise<Response> {
  const body = new URLSearchParams(await req.text());
  const grant = body.get("grant_type") || "";
  const creds = readClientCreds(req, body);

  if (grant === "authorization_code") {
    const code = body.get("code") || "";
    const verifier = body.get("code_verifier") || "";
    const redirectUri = body.get("redirect_uri") || "";

    const sealed = await unseal<any>(env.SEAL_SECRET, code);
    if (!sealed || sealed.typ !== "code")
      return json({ error: "invalid_grant", error_description: "bad code" }, 400);
    if (sealed.exp < Math.floor(Date.now() / 1000))
      return json({ error: "invalid_grant", error_description: "code expired" }, 400);
    if (redirectUri !== sealed.ru)
      return json(
        { error: "invalid_grant", error_description: "redirect_uri mismatch" },
        400
      );

    const computed = await sha256b64url(verifier);
    if (!timingSafeEqual(computed, sealed.cc))
      return json(
        { error: "invalid_grant", error_description: "PKCE verification failed" },
        400
      );

    if (!creds.secret)
      return json(
        { error: "invalid_client", error_description: "client_secret (API key) required" },
        401
      );

    return mintTokens(env, sealed.up, creds);
  }

  if (grant === "refresh_token") {
    const rt = body.get("refresh_token") || "";
    const sealed = await unseal<any>(env.SEAL_SECRET, rt);
    if (!sealed || sealed.typ !== "refresh")
      return json(
        { error: "invalid_grant", error_description: "bad refresh token" },
        400
      );
    if (sealed.exp < Math.floor(Date.now() / 1000))
      return json(
        { error: "invalid_grant", error_description: "refresh token expired" },
        400
      );

    // Confidential clients re-send the secret on refresh; prefer the fresh one,
    // fall back to the secret sealed in the refresh token.
    const secret = creds.secret || sealed.sec;
    if (!secret)
      return json(
        { error: "invalid_client", error_description: "client_secret required" },
        401
      );

    return mintTokens(env, sealed.up, {
      id: creds.id || sealed.ci,
      secret,
    });
  }

  return json(
    { error: "unsupported_grant_type", error_description: grant },
    400
  );
}
