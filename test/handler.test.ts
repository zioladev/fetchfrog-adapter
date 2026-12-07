import { describe, expect, it, vi } from "vitest";
import { handle } from "../api/observe.js";
import { ENV, TOKEN, bytes, fakeFetch } from "./helpers.js";

const ASSET = "https://assets.example.com/campaign/hero-banner.png";

function req(opts: { method?: string; auth?: string | null; body?: unknown; rawBody?: string } = {}) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (opts.auth !== null) headers.authorization = opts.auth ?? `Bearer ${TOKEN}`;
  const method = opts.method ?? "POST";
  return new Request("https://adapter.example.dev/api/observe", {
    method,
    headers,
    body: method === "GET" ? undefined : (opts.rawBody ?? JSON.stringify(opts.body ?? { uri: ASSET })),
  });
}

describe("auth", () => {
  const { deps, calls } = fakeFetch({ [ASSET]: () => new Response(bytes("x")) });

  it.each([
    ["missing header", null],
    ["wrong token", "Bearer not-the-token-at-all-0000"],
    ["token as prefix", `Bearer ${TOKEN}extra`],
    ["truncated token", `Bearer ${TOKEN.slice(0, -1)}`],
    ["wrong scheme", `Basic ${TOKEN}`],
    ["bare token", TOKEN],
    ["empty bearer", "Bearer "],
  ])("rejects %s with 401 and fetches nothing", async (_name, auth) => {
    const res = await handle(req({ auth }), ENV, deps);
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe("Bearer");
    expect(await res.json()).toEqual({ error: "unauthorized" });
    expect(calls).toEqual([]);
  });

  it("accepts the right token (scheme is case-insensitive)", async () => {
    const res = await handle(req({ auth: `bearer ${TOKEN}` }), ENV, deps);
    expect(res.status).toBe(200);
  });

  it("checks auth before the method, so unauthenticated GETs learn nothing", async () => {
    const res = await handle(req({ method: "GET", auth: null }), ENV, deps);
    expect(res.status).toBe(401);
  });
});

describe("configuration fails closed", () => {
  const { deps } = fakeFetch({});
  const quiet = () => vi.spyOn(console, "error").mockImplementation(() => {});

  it("500s when the token is unset, even for a request that sends one", async () => {
    quiet();
    const res = await handle(req(), { ...ENV, FETCHFROG_ADAPTER_TOKEN: undefined }, deps);
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "misconfigured" });
  });

  it("500s when the allowlist is empty rather than allowing everything", async () => {
    quiet();
    const res = await handle(req(), { ...ENV, FETCHFROG_ALLOWED_HOSTS: " , " }, deps);
    expect(res.status).toBe(500);
  });
});

describe("request handling", () => {
  it("returns an observation with 200 for an allowlisted artifact", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes("abc")) });
    const res = await handle(req(), ENV, deps);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.json();
    expect(body.status).toBe("observed");
    expect(body.sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("returns unable_to_read (still 200) for a host off the allowlist", async () => {
    const { deps, calls } = fakeFetch({});
    const res = await handle(req({ body: { uri: "https://elsewhere.example.net/x" } }), ENV, deps);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("unable_to_read");
    expect(body.reason).toBe("host_not_allowed");
    expect(calls).toEqual([]);
  });

  it("405s non-POST methods once authenticated", async () => {
    const { deps } = fakeFetch({});
    const res = await handle(req({ method: "GET" }), ENV, deps);
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe("POST");
  });

  it.each([
    ["invalid JSON", { rawBody: "{nope" }],
    ["missing uri", { body: {} }],
    ["non-string uri", { body: { uri: 42 } }],
    ["empty uri", { body: { uri: "   " } }],
    ["JSON null", { rawBody: "null" }],
  ])("400s on %s", async (_name, opts) => {
    const { deps } = fakeFetch({});
    const res = await handle(req(opts), ENV, deps);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("bad_request");
  });
});

describe("include_text (opt-in)", () => {
  it.each([
    ["a string", "yes"],
    ["a number", 1],
    ["null", null],
    ["an object", { on: true }],
  ])("400s when include_text is %s", async (_name, value) => {
    const { deps, calls } = fakeFetch({});
    const res = await handle(req({ body: { uri: ASSET, include_text: value } }), ENV, deps);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("bad_request");
    expect(calls).toEqual([]);
  });

  it("leaves the response exactly as before when include_text is absent or false", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes("abc")) });
    const plain = await (await handle(req(), ENV, deps)).json();
    const off = await (await handle(req({ body: { uri: ASSET, include_text: false } }), ENV, deps)).json();
    expect(off).toEqual(plain);
    expect("text" in plain).toBe(false);
    expect("text_omitted" in plain).toBe(false);
  });

  it("never returns text for an https read (text: null, not_allowed)", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes("abc")) });
    const res = await handle(req({ body: { uri: ASSET, include_text: true } }), ENV, deps);
    const body = await res.json();
    expect(body).toMatchObject({ status: "observed", text: null, text_omitted: "not_allowed" });
    expect(body.sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("says not_observed when nothing was read", async () => {
    const { deps } = fakeFetch({});
    const res = await handle(req({ body: { uri: "https://elsewhere.example.net/x", include_text: true } }), ENV, deps);
    expect(await res.json()).toMatchObject({ status: "unable_to_read", text: null, text_omitted: "not_observed" });
  });
});
