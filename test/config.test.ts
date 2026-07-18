import { describe, it, expect } from "vitest";
import {
  parseUpstreamFromPath,
  upstreamAllowed,
  hostLooksInternal,
  ipInAnthropicRange,
  Env,
} from "../src/config";

describe("parseUpstreamFromPath", () => {
  it("splits host and path", () => {
    expect(parseUpstreamFromPath("/mcp.devin.ai/mcp")).toEqual({
      host: "mcp.devin.ai",
      path: "/mcp",
    });
  });

  it("handles deep paths", () => {
    expect(parseUpstreamFromPath("/api.example.com/v1/mcp/sse")).toEqual({
      host: "api.example.com",
      path: "/v1/mcp/sse",
    });
  });

  it("rejects a first segment without a dot (reserved words)", () => {
    expect(parseUpstreamFromPath("/authorize")).toBeNull();
    expect(parseUpstreamFromPath("/token")).toBeNull();
  });

  it("rejects empty", () => {
    expect(parseUpstreamFromPath("/")).toBeNull();
  });
});

describe("upstreamAllowed", () => {
  it("allows anything when list empty", () => {
    expect(upstreamAllowed("mcp.devin.ai", {} as Env)).toBe(true);
  });

  it("enforces the allowlist", () => {
    const env = { ALLOWED_UPSTREAM_HOSTS: "mcp.devin.ai, api.foo.com" } as Env;
    expect(upstreamAllowed("mcp.devin.ai", env)).toBe(true);
    expect(upstreamAllowed("evil.com", env)).toBe(false);
  });
});

describe("hostLooksInternal", () => {
  it("blocks internal / metadata hosts", () => {
    for (const h of [
      "localhost",
      "127.0.0.1",
      "10.0.0.5",
      "192.168.1.1",
      "172.16.0.1",
      "169.254.169.254",
      "foo.local",
    ])
      expect(hostLooksInternal(h)).toBe(true);
  });

  it("allows normal public hosts", () => {
    expect(hostLooksInternal("mcp.devin.ai")).toBe(false);
  });
});

describe("ipInAnthropicRange", () => {
  it("matches inside 160.79.104.0/21", () => {
    expect(ipInAnthropicRange("160.79.104.1")).toBe(true);
    expect(ipInAnthropicRange("160.79.111.255")).toBe(true);
  });

  it("rejects outside", () => {
    expect(ipInAnthropicRange("160.79.112.0")).toBe(false);
    expect(ipInAnthropicRange("8.8.8.8")).toBe(false);
  });

  it("rejects malformed / non-IPv4 input (e.g. an empty or spoofed header)", () => {
    for (const bad of ["", "1.2.3", "1.2.3.4.5", "999.1.1.1", "a.b.c.d", "::1"])
      expect(ipInAnthropicRange(bad)).toBe(false);
  });
});
