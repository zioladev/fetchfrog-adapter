import { createHash } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import ssh2, { type ParsedKey } from "ssh2";
import type { AdapterConfig, SftpConfig } from "../src/config.js";
import { observe } from "../src/observe.js";
import { fingerprint } from "../src/sftp.js";
import { CONFIG, FIXED_NOW } from "./helpers.js";
import { keyPair, startServer, type TestServer } from "./sftp-server.js";

const { utils } = ssh2;

const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const fp = (publicKey: string) => fingerprint((utils.parseKey(publicKey) as ParsedKey).getPublicSSH());

const hostKey = keyPair("ed25519");
const clientKey = keyPair("ed25519");
const MAYA = Buffer.from("Maya's list\n- a red bike\n- a telescope\n");
const BIG = Buffer.alloc(100_000, 7).fill("north pole ", 0, 50_000); // spans several 32 KiB reads

let server: TestServer;

function configFor(sftp: Partial<SftpConfig> = {}, rest: Partial<AdapterConfig> = {}): AdapterConfig {
  return {
    ...CONFIG,
    maxBytes: 1_000_000,
    timeoutMs: 2_000,
    sftp: {
      host: "north-pole.test",
      port: server.port,
      username: "santa",
      hostKeySha256: fp(hostKey.publicKey),
      privateKey: Buffer.from(clientKey.privateKey),
      ...sftp,
    },
    ...rest,
  };
}

const uri = (path: string) => `sftp://north-pole.test:${server.port}${path}`;
const run = (u: string, cfg = configFor(), deps = server.deps) =>
  observe(u, cfg, { fetch: globalThis.fetch, now: () => FIXED_NOW, sftp: deps });

beforeAll(async () => {
  server = await startServer({
    hostKey: hostKey.privateKey,
    clientPublicKey: clientKey.publicKey,
    files: {
      "/lists/maya.txt": { content: MAYA },
      "/lists/big.bin": { content: BIG },
      "/lists/short.txt": { content: Buffer.from("only half"), reportedSize: 18 },
      "/lists/grows.txt": { content: Buffer.alloc(5_000, 1), reportedSize: 10 },
      "/lists/drop.bin": { content: BIG, dropAfter: 40_000 },
      "/lists/stall.txt": { content: MAYA, stall: true },
      "/lists": { content: Buffer.alloc(0), directory: true },
      "/lists/huge.bin": { content: Buffer.alloc(10), reportedSize: 5_000_000 },
    },
  });
});
afterAll(() => server.close());

describe("sftp: complete reads", () => {
  it("observes a file: digest and count of exactly the bytes on the server", async () => {
    const o = await run(uri("/lists/maya.txt"));
    expect(o).toMatchObject({
      status: "observed",
      reason: null,
      sha256: sha(MAYA),
      byte_count: MAYA.length,
      artifact_uri: uri("/lists/maya.txt"),
      resolved_uri: `sftp://north-pole.test:${server.port}/lists/maya.txt`,
      observed_size: null,
      size_basis: null,
    });
  });

  it("hashes correctly across many read chunks", async () => {
    const o = await run(uri("/lists/big.bin"));
    expect(o.status).toBe("observed");
    expect(o.sha256).toBe(sha(BIG));
    expect(o.byte_count).toBe(BIG.length);
  });

  it("dials the vetted address, not the hostname", async () => {
    server.connectCalls.length = 0;
    await run(uri("/lists/maya.txt"));
    expect(server.connectCalls).toEqual([`34.0.0.1:${server.port}`]);
  });
});

describe("sftp: partial or broken reads are never evidence", () => {
  it.each([
    ["the server sends fewer bytes than the file's size", "/lists/short.txt", "incomplete_read"],
    ["the server sends more bytes than the file's size", "/lists/grows.txt", "incomplete_read"],
    ["the connection drops mid-file", "/lists/drop.bin", "fetch_failed"],
  ])("unable_to_read with a null digest when %s", async (_name, path, reason) => {
    const o = await run(uri(path));
    expect(o.status).toBe("unable_to_read");
    expect(o.reason).toBe(reason);
    expect(o.sha256).toBeNull();
    expect(o.byte_count).toBeNull();
    expect(o.resolved_uri).toBeNull();
  });

  it("times out with a null digest when the server stalls", async () => {
    const o = await run(uri("/lists/stall.txt"), configFor({}, { timeoutMs: 300 }));
    expect(o).toMatchObject({ status: "unable_to_read", reason: "timeout", sha256: null, byte_count: null });
  });

  it("refuses an oversized file from its reported size without reading it", async () => {
    const o = await run(uri("/lists/huge.bin"));
    expect(o).toMatchObject({
      reason: "oversized",
      observed_size: 5_000_000,
      size_basis: "declared",
      sha256: null,
    });
  });

  it("stops at the cap when the bytes keep coming past it", async () => {
    const o = await run(uri("/lists/grows.txt"), configFor({}, { maxBytes: 1_000 }));
    expect(o).toMatchObject({ reason: "oversized", size_basis: "at_least", sha256: null });
    expect(o.observed_size).toBeGreaterThan(1_000);
  });

  it("reports a missing file and a directory as file_not_found", async () => {
    expect((await run(uri("/lists/nobody.txt"))).reason).toBe("file_not_found");
    expect((await run(uri("/lists"))).reason).toBe("file_not_found");
  });
});

describe("sftp: host identity before login", () => {
  it("rejects a host key that isn't the pinned one, before any login attempt", async () => {
    const before = server.authAttempts;
    const wrongPin = fp(keyPair("ed25519").publicKey);
    const o = await run(uri("/lists/maya.txt"), configFor({ hostKeySha256: wrongPin }));
    expect(o).toMatchObject({ status: "unable_to_read", reason: "host_key_mismatch", sha256: null });
    expect(o.reason_detail).toContain(fp(hostKey.publicKey));
    expect(server.authAttempts).toBe(before);
  });

  it("rejects a server that has no ed25519 host key (no fallback to other key types)", async () => {
    const ecdsaHost = keyPair("ecdsa");
    const other = await startServer({
      hostKey: ecdsaHost.privateKey,
      clientPublicKey: clientKey.publicKey,
      files: { "/lists/maya.txt": { content: MAYA } },
    });
    try {
      // Even pinning the ECDSA key's own fingerprint doesn't help: only ssh-ed25519 is negotiated.
      const cfg = configFor({ port: other.port, hostKeySha256: fp(ecdsaHost.publicKey) });
      const o = await run(`sftp://north-pole.test:${other.port}/lists/maya.txt`, cfg, other.deps);
      expect(o).toMatchObject({ reason: "host_key_mismatch", sha256: null });
      expect(other.authAttempts).toBe(0);
    } finally {
      await other.close();
    }
  });

  it("reports auth_failed when the server refuses the key", async () => {
    const o = await run(uri("/lists/maya.txt"), configFor({ privateKey: Buffer.from(keyPair().privateKey) }));
    expect(o).toMatchObject({ reason: "auth_failed", sha256: null });
  });
});

describe("sftp: which URIs are allowed at all", () => {
  it.each([
    ["another host", "sftp://elsewhere.test/lists/maya.txt", "host_not_allowed"],
    ["another port", "sftp://north-pole.test:2222/lists/maya.txt", "host_not_allowed"],
    ["credentials in the URI", "sftp://santa:pw@north-pole.test/lists/maya.txt", "host_not_allowed"],
    ["an encoded .. segment", "sftp://north-pole.test/lists/a%2F..%2F..%2Fetc%2Fpasswd", "invalid_uri"],
    ["a directory path", "sftp://north-pole.test/lists/", "invalid_uri"],
    ["a query", "sftp://north-pole.test/lists/maya.txt?x=1", "invalid_uri"],
  ])("refuses %s without connecting", async (_name, u, reason) => {
    server.connectCalls.length = 0;
    const cfg = configFor({ port: 22 });
    expect((await run(u, cfg)).reason).toBe(reason);
    expect(server.connectCalls).toEqual([]);
  });

  it("refuses a host whose DNS answer includes a private address", async () => {
    const connects: string[] = [];
    const o = await run(uri("/lists/maya.txt"), configFor(), {
      lookup: async () => ["34.0.0.1", "10.0.0.5"],
      connect: (a, p) => {
        connects.push(a);
        return server.deps.connect(a, p);
      },
    });
    expect(o).toMatchObject({ reason: "host_not_allowed", sha256: null });
    expect(connects).toEqual([]);
  });

  it("refuses sftp:// entirely when SFTP isn't configured", async () => {
    const o = await run(uri("/lists/maya.txt"), { ...CONFIG, sftp: null });
    expect(o.reason).toBe("scheme_not_allowed");
  });
});
