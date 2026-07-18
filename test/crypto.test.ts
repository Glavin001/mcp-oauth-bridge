import { describe, it, expect } from "vitest";
import {
  seal,
  unseal,
  sha256b64url,
  b64urlEncode,
  b64urlDecode,
  timingSafeEqual,
} from "../src/crypto";

const SECRET = "test-seal-secret-please-change";

describe("base64url", () => {
  it("round-trips arbitrary bytes", () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    expect(Array.from(b64urlDecode(b64urlEncode(bytes)))).toEqual(
      Array.from(bytes)
    );
  });
});

describe("seal / unseal", () => {
  it("round-trips an object", async () => {
    const obj = { typ: "access", up: "mcp.devin.ai/mcp", sec: "sk-123", exp: 999 };
    const t = await seal(SECRET, obj);
    expect(await unseal(SECRET, t)).toEqual(obj);
  });

  it("returns null with the wrong secret", async () => {
    const t = await seal(SECRET, { a: 1 });
    expect(await unseal("wrong-secret", t)).toBeNull();
  });

  it("returns null on tamper", async () => {
    let t = await seal(SECRET, { a: 1 });
    t = t.slice(0, -2) + (t.slice(-2) === "AA" ? "BB" : "AA");
    expect(await unseal(SECRET, t)).toBeNull();
  });
});

describe("PKCE S256", () => {
  // Canonical test vector from RFC 7636 Appendix B.
  it("matches the RFC 7636 vector", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    expect(await sha256b64url(verifier)).toBe(expectedChallenge);
  });
});

describe("timingSafeEqual", () => {
  it("true for equal, false for not", () => {
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);
    expect(timingSafeEqual("abc", "abcd")).toBe(false);
  });
});
