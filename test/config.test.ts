import { describe, expect, it } from "vitest";
import { ConfigError, DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT_MS, loadConfig } from "../src/config.js";

const base = { FETCHFROG_ADAPTER_TOKEN: "a".repeat(32), FETCHFROG_ALLOWED_HOSTS: "assets.example.com" };

describe("loadConfig", () => {
  it("applies defaults", () => {
    const c = loadConfig(base);
    expect(c.maxBytes).toBe(DEFAULT_MAX_BYTES);
    expect(DEFAULT_MAX_BYTES).toBe(10_000_000);
    expect(c.timeoutMs).toBe(DEFAULT_TIMEOUT_MS);
  });

  it("normalises the allowlist", () => {
    const c = loadConfig({ ...base, FETCHFROG_ALLOWED_HOSTS: " Assets.Example.com ,feeds.example.org,," });
    expect([...c.allowedHosts]).toEqual(["assets.example.com", "feeds.example.org"]);
  });

  it.each([
    ["short token", { FETCHFROG_ADAPTER_TOKEN: "short" }],
    ["no token", { FETCHFROG_ADAPTER_TOKEN: undefined }],
    ["no hosts", { FETCHFROG_ALLOWED_HOSTS: "" }],
    ["bad max bytes", { FETCHFROG_MAX_BYTES: "-5" }],
    ["bad timeout", { FETCHFROG_FETCH_TIMEOUT_MS: "soon" }],
  ])("rejects %s", (_name, override) => {
    expect(() => loadConfig({ ...base, ...override })).toThrow(ConfigError);
  });
});
