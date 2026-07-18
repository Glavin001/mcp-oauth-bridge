import { Env, parseUpstreamFromPath } from "./config";
import {
  handleAuthorize,
  handleToken,
  protectedResourceMetadata,
  authServerMetadata,
  corsHeaders,
} from "./oauth";
import { handleProxy } from "./proxy";

/**
 * Match either RFC 9728 prefix style (/.well-known/<marker>/<suffix>)
 * or the appended style (/<suffix>/.well-known/<marker>).
 * Returns the resource path suffix (may be "") when matched.
 */
function matchWellKnown(
  pathname: string,
  marker: string
): { hit: boolean; suffix: string } {
  const wk = `/.well-known/${marker}`;
  if (pathname === wk) return { hit: true, suffix: "" };
  if (pathname.startsWith(wk + "/"))
    return { hit: true, suffix: pathname.slice(wk.length) };
  if (pathname.endsWith(wk) && pathname.length > wk.length)
    return { hit: true, suffix: pathname.slice(0, pathname.length - wk.length) };
  return { hit: false, suffix: "" };
}

function json(obj: unknown): Response {
  return new Response(JSON.stringify(obj), {
    status: 200,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (!env.SEAL_SECRET) {
      return new Response("server misconfigured: SEAL_SECRET not set", {
        status: 500,
      });
    }

    const url = new URL(req.url);
    const origin = url.origin;

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // --- OAuth discovery ---
    const pr = matchWellKnown(url.pathname, "oauth-protected-resource");
    if (pr.hit) {
      const resource = pr.suffix ? `${origin}${pr.suffix}` : origin;
      return json(protectedResourceMetadata(origin, resource));
    }
    const as = matchWellKnown(url.pathname, "oauth-authorization-server");
    if (as.hit) {
      return json(authServerMetadata(origin));
    }

    // --- OAuth endpoints ---
    if (url.pathname === "/authorize") return handleAuthorize(url, env);
    if (url.pathname === "/token" && req.method === "POST")
      return handleToken(req, env);

    // --- health / root ---
    if (url.pathname === "/" || url.pathname === "") {
      return new Response("mcp-oauth-bridge: OK", {
        status: 200,
        headers: corsHeaders(),
      });
    }

    // --- everything else on a valid upstream path -> proxy ---
    if (parseUpstreamFromPath(url.pathname)) {
      return handleProxy(req, url, env);
    }

    return new Response("not found", { status: 404, headers: corsHeaders() });
  },
};
