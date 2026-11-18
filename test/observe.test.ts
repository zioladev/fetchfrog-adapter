import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { CONTRACT_VERSION, type Observation } from "../src/contract.js";
import { observe } from "../src/observe.js";
import { CONFIG, FIXED_NOW, bytes, chunked, fakeFetch } from "./helpers.js";

const ASSET = "https://assets.example.com/campaign/hero-banner.png";
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");

const OBSERVATION_KEYS = [
  "artifact_uri",
  "byte_count",
  "contract",
  "observed_at",
  "observed_size",
  "reason",
  "reason_detail",
  "resolved_uri",
  "sha256",
  "size_basis",
  "status",
];

function expectShape(o: Observation) {
  expect(Object.keys(o).sort()).toEqual(OBSERVATION_KEYS);
  expect(o.contract).toBe(CONTRACT_VERSION);
  expect(o.observed_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  expect(o).not.toHaveProperty("verdict");
  expect(o).not.toHaveProperty("match");
}

describe("hashing", () => {
  it("hashes the exact bytes with SHA-256 (known vector)", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes("abc")) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(o.byte_count).toBe(3);
  });

  it("hashes an empty body to the empty-input digest", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(new Uint8Array(0)) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.status).toBe("observed");
    expect(o.sha256).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(o.byte_count).toBe(0);
  });

  it("gives the same digest however the bytes are chunked", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(chunked("nightly-", "feed-", "2026-11-18\n")) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.sha256).toBe(sha("nightly-feed-2026-11-18\n"));
    expect(o.byte_count).toBe(24);
  });

  it("hashes binary bytes, not a text decoding of them", async () => {
    const raw = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x80]);
    const { deps } = fakeFetch({ [ASSET]: () => new Response(raw) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.sha256).toBe(sha(raw));
    expect(o.byte_count).toBe(8);
  });

  it("ignores digest-looking headers and lying Content-Length; only the bytes count", async () => {
    const { deps } = fakeFetch({
      [ASSET]: () =>
        new Response(bytes("real"), {
          headers: { etag: '"deadbeef"', "content-md5": "AAAA", "x-checksum-sha256": "0".repeat(64), "content-length": "2" },
        }),
    });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.sha256).toBe(sha("real"));
    expect(o.byte_count).toBe(4);
  });
});

describe("contract shape", () => {
  it("observed: every field present, reason null", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes("x")) });
    const o = await observe(ASSET, CONFIG, deps);
    expectShape(o);
    expect(o).toEqual({
      contract: "fetchfrog.observation/v1",
      status: "observed",
      reason: null,
      reason_detail: null,
      artifact_uri: ASSET,
      resolved_uri: ASSET,
      sha256: sha("x"),
      byte_count: 1,
      observed_size: null,
      size_basis: null,
      observed_at: FIXED_NOW.toISOString(),
    });
  });

  it("unable_to_read: same keys, evidence fields null", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response("nope", { status: 404 }) });
    const o = await observe(ASSET, CONFIG, deps);
    expectShape(o);
    expect(o.status).toBe("unable_to_read");
    expect(o.reason).toBe("upstream_http_error");
    expect(o.reason_detail).toContain("404");
    expect(o.sha256).toBeNull();
    expect(o.byte_count).toBeNull();
    expect(o.resolved_uri).toBeNull();
    expect(o.observed_size).toBeNull();
    expect(o.size_basis).toBeNull();
    expect(o.artifact_uri).toBe(ASSET);
  });

  it("round-trips through JSON unchanged", async () => {
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes("x")) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(JSON.parse(JSON.stringify(o))).toEqual(o);
  });
});

describe("allowlist", () => {
  it("refuses a host that is not allowlisted, without fetching", async () => {
    const { deps, calls } = fakeFetch({});
    const o = await observe("https://internal.example.net/secret.txt", CONFIG, deps);
    expect(o.reason).toBe("host_not_allowed");
    expect(calls).toEqual([]);
  });

  it("matches hosts case-insensitively", async () => {
    const url = "https://FEEDS.example.org/nightly/feed.csv";
    const { deps } = fakeFetch({ "https://feeds.example.org/nightly/feed.csv": () => new Response(bytes("a,b\n")) });
    const o = await observe(url, CONFIG, deps);
    expect(o.status).toBe("observed");
    expect(o.artifact_uri).toBe(url);
  });

  it("does not match lookalike or suffix hosts", async () => {
    const { deps, calls } = fakeFetch({});
    for (const u of [
      "https://assets.example.com.attacker.test/x",
      "https://evil-assets.example.com/x",
      "https://sub.assets.example.com/x",
    ]) {
      expect((await observe(u, CONFIG, deps)).reason).toBe("host_not_allowed");
    }
    expect(calls).toEqual([]);
  });

  it("refuses http, file and other schemes", async () => {
    const { deps, calls } = fakeFetch({});
    for (const u of ["http://assets.example.com/x", "file:///etc/passwd", "ftp://assets.example.com/x"]) {
      expect((await observe(u, CONFIG, deps)).reason).toBe("scheme_not_allowed");
    }
    expect(calls).toEqual([]);
  });

  it("refuses explicit ports and embedded credentials on an allowed host", async () => {
    const { deps, calls } = fakeFetch({});
    expect((await observe("https://assets.example.com:8443/x", CONFIG, deps)).reason).toBe("host_not_allowed");
    expect((await observe("https://user:pw@assets.example.com/x", CONFIG, deps)).reason).toBe("host_not_allowed");
    expect(calls).toEqual([]);
  });

  it("refuses an unparseable URI", async () => {
    const { deps } = fakeFetch({});
    expect((await observe("not a url", CONFIG, deps)).reason).toBe("invalid_uri");
  });
});

describe("redirects", () => {
  const redirect = (to: string, status = 302) => () => new Response(null, { status, headers: { location: to } });

  it("follows a redirect to another allowlisted host and reports where the bytes came from", async () => {
    const final = "https://feeds.example.org/2026-11-18/feed.csv";
    const { deps, calls } = fakeFetch({ [ASSET]: redirect(final, 301), [final]: () => new Response(bytes("data")) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.status).toBe("observed");
    expect(o.artifact_uri).toBe(ASSET);
    expect(o.resolved_uri).toBe(final);
    expect(o.sha256).toBe(sha("data"));
    expect(calls).toEqual([ASSET, final]);
  });

  it("resolves relative Location headers", async () => {
    const final = "https://assets.example.com/campaign/v2/hero-banner.png";
    const { deps } = fakeFetch({ [ASSET]: redirect("v2/hero-banner.png"), [final]: () => new Response(bytes("v2")) });
    expect((await observe(ASSET, CONFIG, deps)).resolved_uri).toBe(final);
  });

  it("refuses a redirect off the allowlist and never requests it", async () => {
    const off = "https://169.254.169.254/latest/meta-data/";
    const { deps, calls } = fakeFetch({ [ASSET]: redirect(off), [off]: () => new Response("leak") });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.reason).toBe("redirect_not_allowed");
    expect(calls).toEqual([ASSET]);
  });

  it("refuses a redirect down to http", async () => {
    const { deps, calls } = fakeFetch({ [ASSET]: redirect("http://assets.example.com/campaign/hero-banner.png") });
    expect((await observe(ASSET, CONFIG, deps)).reason).toBe("redirect_not_allowed");
    expect(calls).toEqual([ASSET]);
  });

  it("gives up after too many redirects", async () => {
    const loop = "https://assets.example.com/loop";
    const { deps } = fakeFetch({ [loop]: redirect(loop) });
    expect((await observe(loop, CONFIG, deps)).reason).toBe("too_many_redirects");
  });

  it("asks fetch not to follow redirects itself", async () => {
    let seen: RequestRedirect | undefined;
    const { deps } = fakeFetch({ [ASSET]: (_u, init) => ((seen = init?.redirect), new Response(bytes("x"))) });
    await observe(ASSET, CONFIG, deps);
    expect(seen).toBe("manual");
  });
});

describe("limits and failures", () => {
  it("oversized by declared length: no body read, declared size reported, nothing hashed", async () => {
    let pulled = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        controller.enqueue(bytes("x".repeat(100)));
      },
    });
    const { deps } = fakeFetch({
      [ASSET]: () => new Response(body, { headers: { "content-length": "999999" } }),
    });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o).toMatchObject({
      status: "unable_to_read",
      reason: "oversized",
      observed_size: 999999,
      size_basis: "declared",
      sha256: null,
      byte_count: null,
      resolved_uri: null,
    });
    expect(pulled).toBeLessThanOrEqual(1); // at most the stream's initial prefetch
  });

  it("oversized while reading (no Content-Length): stops, reports at_least, nothing hashed", async () => {
    const big = "x".repeat(600);
    const { deps } = fakeFetch({ [ASSET]: () => new Response(chunked(big, big, big)) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o).toMatchObject({
      status: "unable_to_read",
      reason: "oversized",
      observed_size: 1200, // stopped after the chunk that crossed 1024; the third chunk is never read
      size_basis: "at_least",
      sha256: null,
      byte_count: null,
    });
  });

  it("oversized when Content-Length understates the real size: at_least, not the declared figure", async () => {
    const big = "z".repeat(700);
    const { deps } = fakeFetch({
      [ASSET]: () => new Response(chunked(big, big), { headers: { "content-length": "700" } }),
    });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.reason).toBe("oversized");
    expect(o.size_basis).toBe("at_least");
    expect(o.observed_size).toBe(1400);
    expect(o.sha256).toBeNull();
  });

  it("never returns a hash when the body stream breaks partway", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes("first half of the file"));
        controller.error(new TypeError("terminated: other side closed"));
      },
    });
    const { deps } = fakeFetch({ [ASSET]: () => new Response(body) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.status).toBe("unable_to_read");
    expect(o.reason).toBe("fetch_failed");
    expect(o.sha256).toBeNull();
    expect(o.byte_count).toBeNull();
  });

  it("accepts a body exactly at the cap", async () => {
    const exact = "y".repeat(1024);
    const { deps } = fakeFetch({ [ASSET]: () => new Response(bytes(exact)) });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.status).toBe("observed");
    expect(o.byte_count).toBe(1024);
  });

  it("times out a source that never finishes", async () => {
    const { deps } = fakeFetch({
      [ASSET]: (_u, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        }),
    });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.reason).toBe("timeout");
  });

  it("reports network failures as fetch_failed", async () => {
    const { deps } = fakeFetch({
      [ASSET]: () => {
        throw new TypeError("fetch failed: getaddrinfo ENOTFOUND");
      },
    });
    const o = await observe(ASSET, CONFIG, deps);
    expect(o.reason).toBe("fetch_failed");
    expect(o.reason_detail).toContain("ENOTFOUND");
  });
});
