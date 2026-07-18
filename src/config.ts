export interface Env {
  /** REQUIRED secret: key used to seal/unseal tokens. 32+ random bytes. */
  SEAL_SECRET: string;
  /** Comma-separated allowlist of upstream hosts. Empty = allow any (dev only). */
  ALLOWED_UPSTREAM_HOSTS?: string;
  /** Access token lifetime, seconds. Default 3600. */
  ACCESS_TTL_SECONDS?: string;
  /** Refresh token lifetime, seconds. Default 2592000 (30 days). */
  REFRESH_TTL_SECONDS?: string;
  /** "true" to only accept MCP traffic from Anthropic's egress range. Default off. */
  RESTRICT_TO_ANTHROPIC_EGRESS?: string;
}

/** Split "/host/rest/of/path" into { host, path } where path keeps its leading slash. */
export function parseUpstreamFromPath(
  pathname: string
): { host: string; path: string } | null {
  const trimmed = pathname.replace(/^\/+/, "");
  if (!trimmed) return null;
  const slash = trimmed.indexOf("/");
  const host = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const path = slash === -1 ? "" : trimmed.slice(slash);
  // Sanity: an upstream host must contain a dot (rules out "authorize", "token", etc.)
  if (!host.includes(".")) return null;
  return { host, path };
}

export function upstreamAllowed(host: string, env: Env): boolean {
  const list = (env.ALLOWED_UPSTREAM_HOSTS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (list.length === 0) return true; // no allowlist configured -> allow (see §7)
  return list.includes(host.toLowerCase());
}

const BLOCKED_HOST_PATTERNS = [
  /^localhost$/i,
  /\.local$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./, // link-local, includes cloud metadata 169.254.169.254
  /^0\./,
  /^\[/, // IPv6 literals like [::1]
  /metadata/i,
];

/** Cheap SSRF guard: reject obviously-internal upstream hosts. */
export function hostLooksInternal(host: string): boolean {
  return BLOCKED_HOST_PATTERNS.some((re) => re.test(host));
}

/** Is an IPv4 string inside Anthropic's documented egress range 160.79.104.0/21? */
export function ipInAnthropicRange(ip: string): boolean {
  const parts = ip.split(".").map((n) => parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => isNaN(n) || n < 0 || n > 255))
    return false;
  const ipInt =
    ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
  const base = ((160 << 24) >>> 0) + (79 << 16) + (104 << 8) + 0;
  const mask = (~0 << (32 - 21)) >>> 0;
  return (ipInt & mask) === (base & mask);
}
