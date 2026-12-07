/**
 * Slice 1b: observe one file on the pinned SFTP server.
 *
 * Order of trust, and why:
 *   1. The URI must name exactly the configured host (and port). The host-key pin is bound to
 *      that host, so it can never be "borrowed" for a different server.
 *   2. DNS is resolved once; every answer must be a public address; we dial that exact address.
 *   3. Host key negotiation is restricted to ssh-ed25519 and the key must match the pinned
 *      SHA256 fingerprint. This happens during the handshake, BEFORE the adapter logs in, so a
 *      server that isn't ours never sees our key signature. No trust-on-first-use, ever.
 *   4. Login is key-only (no password is configured or sent).
 *   5. The file is read start to EOF, every byte through SHA-256, counted. The digest is
 *      produced only after EOF *and* only if the count equals the size the server reported
 *      when the file was opened. A partial transfer, timeout, size-cap stop or dropped
 *      connection returns unable_to_read with sha256: null.
 *   6. Opt-in text (src/text.ts): only if the caller asked, only for files under
 *      FETCHFROG_SFTP_TEXT_DIRS, and only from the same bytes that went into the hash, so the
 *      text can never describe a different read than the digest does.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
// ssh2 is CommonJS: Node's ESM loader can't see its named exports, so take the default export.
import ssh2, { type ConnectConfig, type SFTPWrapper, type Stats } from "ssh2";
import type { AdapterConfig, SftpConfig } from "./config.js";
import { CONTRACT_VERSION, type Observation, type SizeBasis, type UnableReason } from "./contract.js";
import { AddressRefused, resolvePublic, type Lookup } from "./net-guard.js";
import { decodeText, omitted, TEXT_MAX_BYTES, textAllowedFor, type TextResult } from "./text.js";

const { Client } = ssh2;

export interface SftpDeps {
  lookup: Lookup;
  /** Opens a TCP socket to an already-vetted address. */
  connect: (address: string, port: number) => net.Socket;
}

export const defaultSftpDeps: SftpDeps = {
  lookup: async (host) => (await dns.lookup(host, { all: true, verbatim: true })).map((r) => r.address),
  connect: (address, port) => net.connect({ host: address, port }),
};

const READ_CHUNK = 32 * 1024;
const SFTP_NO_SUCH_FILE = 2;

class Unable extends Error {
  constructor(
    readonly reason: UnableReason,
    readonly detail: string,
    readonly size?: { observed_size: number; size_basis: SizeBasis },
  ) {
    super(detail);
  }
}

/** OpenSSH-style fingerprint of a public-key blob: "SHA256:" + unpadded base64. */
export function fingerprint(blob: Buffer): string {
  return `SHA256:${createHash("sha256").update(blob).digest("base64").replace(/=+$/, "")}`;
}

/** The key type is the first SSH string inside the blob, e.g. "ssh-ed25519". */
export function keyTypeFromBlob(blob: Buffer): string {
  if (blob.length < 4) return "unknown";
  const len = blob.readUInt32BE(0);
  if (len === 0 || len > 64 || 4 + len > blob.length) return "unknown";
  return blob.subarray(4, 4 + len).toString("ascii");
}

function sameFingerprint(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Parses and checks an sftp:// URI against the one configured server. Returns the remote path. */
export function checkSftpUri(url: URL, cfg: SftpConfig): string {
  if (url.username !== "" || url.password !== "") {
    throw new Unable("host_not_allowed", "sftp:// URIs must not carry credentials");
  }
  // Non-special URL schemes keep the host's case, so compare lowercased.
  const host = url.hostname.toLowerCase();
  if (host !== cfg.host) {
    throw new Unable("host_not_allowed", `${url.hostname} is not the configured SFTP host`);
  }
  if (url.port !== "" && Number(url.port) !== cfg.port) {
    throw new Unable("host_not_allowed", `port ${url.port} is not the configured SFTP port`);
  }
  if (url.search !== "" || url.hash !== "") {
    throw new Unable("invalid_uri", "sftp:// URIs take no query or fragment");
  }
  let path: string;
  try {
    path = decodeURIComponent(url.pathname);
  } catch {
    throw new Unable("invalid_uri", "path is not valid percent-encoding");
  }
  const segments = path.split("/").slice(1);
  const bad =
    !path.startsWith("/") ||
    path.endsWith("/") ||
    path.includes("\0") ||
    segments.some((s) => s === "" || s === "." || s === "..");
  if (bad) throw new Unable("invalid_uri", "path must be an absolute file path with no '.', '..' or empty parts");
  return path;
}

export function resolvedSftpUri(cfg: SftpConfig, path: string): string {
  const port = cfg.port === 22 ? "" : `:${cfg.port}`;
  const host = net.isIPv6(cfg.host) ? `[${cfg.host}]` : cfg.host;
  return `sftp://${host}${port}${path.split("/").map(encodeURIComponent).join("/")}`;
}

/**
 * Observe one file over SFTP. Never throws for remote problems; those come back as
 * status "unable_to_read" with a null digest.
 */
export async function observeSftp(
  artifactUri: string,
  url: URL,
  config: AdapterConfig & { sftp: SftpConfig },
  now: () => Date,
  deps: SftpDeps = defaultSftpDeps,
  includeText = false,
): Promise<Observation> {
  const cfg = config.sftp;
  // Only callers that asked get the text keys; everyone else gets the unchanged v1 shape.
  const withText = (o: Observation, t: TextResult): Observation => (includeText ? { ...o, ...t } : o);
  const unable = (u: Unable): Observation => withText(unableBody(u), omitted("not_observed"));
  function unableBody(u: Unable): Observation {
    return {
      contract: CONTRACT_VERSION,
      status: "unable_to_read",
      reason: u.reason,
      reason_detail: u.detail,
      artifact_uri: artifactUri,
      resolved_uri: null,
      sha256: null,
      byte_count: null,
      observed_size: u.size?.observed_size ?? null,
      size_basis: u.size?.size_basis ?? null,
      observed_at: now().toISOString(),
    };
  }

  let path: string;
  try {
    path = checkSftpUri(url, cfg);
  } catch (err) {
    if (err instanceof Unable) return unable(err);
    throw err;
  }
  // Decided before connecting; the bytes themselves are only kept when this is true.
  const keepText = includeText && textAllowedFor(path, cfg.textDirs);

  let rejectedHostKey: string | null = null;
  let timedOut = false;
  let socket: net.Socket | undefined;
  const client = new Client();

  // Any connection-level failure (socket error, SSH error, early close) rejects `broken`,
  // which every step races against, so nothing waits on a callback that will never come.
  let fail!: (err: unknown) => void;
  const broken = new Promise<never>((_, reject) => {
    fail = reject;
  });
  broken.catch(() => {});
  const step = <T>(p: Promise<T>): Promise<T> => Promise.race([p, broken]);

  const work = (async () => {
    let address: string;
    try {
      address = await resolvePublic(cfg.host, deps.lookup);
    } catch (err) {
      if (err instanceof AddressRefused) throw new Unable("host_not_allowed", err.message);
      throw err;
    }

    socket = deps.connect(address, cfg.port);
    socket.on("error", fail);
    await step(new Promise<void>((resolve) => socket!.once("connect", () => resolve())));

    client.on("error", fail);
    client.on("close", () => fail(new Error("connection closed before the read finished")));
    const connectConfig: ConnectConfig = {
      sock: socket,
      username: cfg.username,
      privateKey: cfg.privateKey,
      tryKeyboard: false,
      readyTimeout: 0, // the overall deadline below governs
      algorithms: { serverHostKey: ["ssh-ed25519"] },
      hostVerifier: (key: Buffer) => {
        const type = keyTypeFromBlob(key);
        const seen = fingerprint(key);
        const ok = type === "ssh-ed25519" && sameFingerprint(seen, cfg.hostKeySha256);
        if (!ok) rejectedHostKey = `${type} ${seen}`;
        return ok; // false aborts the handshake before any authentication is attempted
      },
    };
    await step(
      new Promise<void>((resolve) => {
        client.once("ready", () => resolve());
        client.connect(connectConfig);
      }),
    );

    const sftp = await step(
      new Promise<SFTPWrapper>((resolve, reject) => client.sftp((err, s) => (err ? reject(err) : resolve(s)))),
    );

    const handle = await step(
      new Promise<Buffer>((resolve, reject) =>
        sftp.open(path, "r", (err, h) => {
          if (!err) return resolve(h);
          if ((err as { code?: unknown }).code === SFTP_NO_SUCH_FILE) {
            return reject(new Unable("file_not_found", `${path} does not exist`));
          }
          reject(err);
        }),
      ),
    );

    const stats = await step(
      new Promise<Stats>((resolve, reject) => sftp.fstat(handle, (err, s) => (err ? reject(err) : resolve(s)))),
    );
    if (!stats.isFile()) throw new Unable("file_not_found", `${path} is not a regular file`);
    if (typeof stats.size !== "number") {
      throw new Unable("incomplete_read", "server did not report the file's size, so completeness can't be checked");
    }
    if (stats.size > config.maxBytes) {
      throw new Unable("oversized", `file is ${stats.size} bytes; limit is ${config.maxBytes}`, {
        observed_size: stats.size,
        size_basis: "declared",
      });
    }

    const hash = createHash("sha256");
    const buf = Buffer.alloc(READ_CHUNK);
    let byteCount = 0;
    // Copies of the hashed chunks, kept only while the file could still fit the text cap.
    let kept: Buffer[] | null = keepText ? [] : null;
    for (;;) {
      const position = byteCount;
      const nb = await step(
        new Promise<number>((resolve, reject) =>
          sftp.read(handle, buf, 0, READ_CHUNK, position, (err, n) => (err ? reject(err) : resolve(n))),
        ),
      );
      if (nb === 0) break; // EOF
      byteCount += nb;
      if (byteCount > config.maxBytes) {
        throw new Unable("oversized", `passed the ${config.maxBytes}-byte limit while reading; stopped`, {
          observed_size: byteCount,
          size_basis: "at_least",
        });
      }
      hash.update(buf.subarray(0, nb));
      if (kept !== null) {
        // `buf` is reused for the next read, so keep a copy, never a view.
        if (byteCount <= TEXT_MAX_BYTES) kept.push(Buffer.from(buf.subarray(0, nb)));
        else kept = null; // too big to return as text; the hash goes on as usual
      }
    }

    if (byteCount !== stats.size) {
      throw new Unable(
        "incomplete_read",
        `read ${byteCount} bytes but the file was ${stats.size} bytes when opened; not hashed`,
      );
    }

    sftp.close(handle, () => {}); // best effort; the bytes are already counted
    const text: TextResult = !keepText
      ? omitted("not_allowed")
      : kept === null
        ? omitted("too_large")
        : decodeText(Buffer.concat(kept));
    return { sha256: hash.digest("hex"), byteCount, text };
  })();
  work.catch(() => {}); // if the deadline wins, a late rejection here is expected and ignored

  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      reject(new Unable("timeout", `no complete read within ${config.timeoutMs} ms`));
    }, config.timeoutMs);
  });

  try {
    const { sha256, byteCount, text } = await Promise.race([work, deadline]);
    return withText(
      {
        contract: CONTRACT_VERSION,
        status: "observed",
        reason: null,
        reason_detail: null,
        artifact_uri: artifactUri,
        resolved_uri: resolvedSftpUri(cfg, path),
        sha256,
        byte_count: byteCount,
        observed_size: null,
        size_basis: null,
        observed_at: now().toISOString(),
      },
      text,
    );
  } catch (err) {
    return unable(classify(err, rejectedHostKey, timedOut, config.timeoutMs));
  } finally {
    clearTimeout(timer);
    client.removeAllListeners("error");
    client.removeAllListeners("close");
    client.on("error", () => {}); // late errors after we've answered are irrelevant
    client.end();
    socket?.destroy();
  }
}

function classify(err: unknown, rejectedHostKey: string | null, timedOut: boolean, timeoutMs: number): Unable {
  // Host-key problems win over whatever error the aborted handshake produced.
  if (rejectedHostKey !== null) {
    return new Unable("host_key_mismatch", `server presented ${rejectedHostKey}, which is not the pinned key`);
  }
  const message = (err instanceof Error ? err.message : String(err)).slice(0, 200);
  if (/no matching host key/i.test(message)) {
    return new Unable("host_key_mismatch", "server offered no ssh-ed25519 host key");
  }
  if (err instanceof Unable) return err;
  if (timedOut) return new Unable("timeout", `no complete read within ${timeoutMs} ms`);
  if ((err as { level?: unknown } | null)?.level === "client-authentication") {
    return new Unable("auth_failed", "server refused the adapter's key login");
  }
  const code = (err as { code?: unknown } | null)?.code;
  return new Unable("fetch_failed", typeof code === "string" ? `${code}: ${message}` : message);
}
