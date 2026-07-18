// AES-256-GCM sealing + base64url + PKCE helpers. No dependencies.

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(s: string): Uint8Array {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveKey(secret: string): Promise<CryptoKey> {
  // 256-bit AES-GCM key derived from the configured secret.
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(secret));
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/** Encrypt a small JSON payload into an opaque base64url token. */
export async function seal(secret: string, payload: object): Promise<string> {
  const key = await deriveKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = enc.encode(JSON.stringify(payload));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt)
  );
  const out = new Uint8Array(1 + iv.length + ct.length);
  out[0] = 1; // format version
  out.set(iv, 1);
  out.set(ct, 1 + iv.length);
  return b64urlEncode(out);
}

/** Decrypt a token produced by seal(). Returns null on any failure/tamper. */
export async function unseal<T = any>(
  secret: string,
  token: string
): Promise<T | null> {
  try {
    const raw = b64urlDecode(token);
    if (raw.length < 14 || raw[0] !== 1) return null;
    const iv = raw.slice(1, 13);
    const ct = raw.slice(13);
    const key = await deriveKey(secret);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return JSON.parse(dec.decode(new Uint8Array(pt))) as T;
  } catch {
    return null;
  }
}

/** base64url(SHA-256(input)) — the PKCE S256 transform. */
export async function sha256b64url(input: string): Promise<string> {
  const h = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return b64urlEncode(new Uint8Array(h));
}

/** Constant-time string comparison. */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}
