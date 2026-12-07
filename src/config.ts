// ssh2 is CommonJS: Node's ESM loader can't see its named exports, so take the default export.
import ssh2 from "ssh2";

const { utils: sshUtils } = ssh2;

export interface AdapterConfig {
  token: string;
  allowedHosts: ReadonlySet<string>;
  maxBytes: number;
  timeoutMs: number;
  /** The one SFTP server the adapter may read from, or null when SFTP isn't configured. */
  sftp: SftpConfig | null;
}

/**
 * One pinned SFTP server. The host-key pin is bound to this host and port:
 * an sftp:// URI that names anything else is refused before any connection.
 */
export interface SftpConfig {
  /** Lowercase hostname or IP literal, exactly as sftp:// URIs must name it. */
  host: string;
  port: number;
  username: string;
  /** Pinned ED25519 host key, OpenSSH form: "SHA256:" + 43 chars of unpadded base64. */
  hostKeySha256: string;
  /** OpenSSH private key text (ed25519, unencrypted). Never logged, never echoed. */
  privateKey: Buffer;
  /**
   * Directories (absolute, ending in "/") whose files may be returned as text when a caller
   * sends "include_text": true. Empty means never. From FETCHFROG_SFTP_TEXT_DIRS.
   */
  textDirs: readonly string[];
}

export const DEFAULT_MAX_BYTES = 10_000_000; // 10 MB
export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_REDIRECTS = 5;
export const DEFAULT_SFTP_PORT = 22;

export class ConfigError extends Error {}

function positiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new ConfigError(`${name} must be a positive integer`);
  }
  return n;
}

/**
 * Reads config from the environment. Fails closed: a missing token or an empty
 * allowlist is a configuration error, never "allow everything".
 */
export function loadConfig(env: Record<string, string | undefined> = process.env): AdapterConfig {
  const token = env.FETCHFROG_ADAPTER_TOKEN?.trim() ?? "";
  if (token.length < 16) {
    throw new ConfigError("FETCHFROG_ADAPTER_TOKEN must be set (at least 16 characters)");
  }

  const allowedHosts = new Set(
    (env.FETCHFROG_ALLOWED_HOSTS ?? "")
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter((h) => h.length > 0),
  );
  if (allowedHosts.size === 0) {
    throw new ConfigError("FETCHFROG_ALLOWED_HOSTS must list at least one host");
  }

  return {
    token,
    allowedHosts,
    maxBytes: positiveInt(env.FETCHFROG_MAX_BYTES, DEFAULT_MAX_BYTES, "FETCHFROG_MAX_BYTES"),
    timeoutMs: positiveInt(env.FETCHFROG_FETCH_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, "FETCHFROG_FETCH_TIMEOUT_MS"),
    sftp: loadSftpConfig(env),
  };
}

const SFTP_REQUIRED = [
  "FETCHFROG_SFTP_HOST",
  "FETCHFROG_SFTP_USER",
  "FETCHFROG_SFTP_HOST_KEY_SHA256",
  "FETCHFROG_SFTP_PRIVATE_KEY_B64",
] as const;

/**
 * SFTP is optional: with none of its variables set, sftp:// URIs are simply refused.
 * Setting some but not all is a configuration error (fail closed, never half-configured).
 *
 * Error messages name variables only. They never include a key or any part of one.
 */
export function loadSftpConfig(env: Record<string, string | undefined>): SftpConfig | null {
  const value = (name: string) => env[name]?.trim() ?? "";
  const missing = SFTP_REQUIRED.filter((name) => value(name) === "");
  if (missing.length === SFTP_REQUIRED.length && value("FETCHFROG_SFTP_PORT") === "") return null;
  if (missing.length > 0) {
    throw new ConfigError(`SFTP is partly configured; missing ${missing.join(", ")}`);
  }

  const host = value("FETCHFROG_SFTP_HOST").toLowerCase();
  // A bare hostname or IPv4/IPv6 literal. No scheme, port, path, user or brackets.
  if (!/^[a-z0-9.-]+$/.test(host) && !/^[0-9a-f:]+$/.test(host)) {
    throw new ConfigError("FETCHFROG_SFTP_HOST must be a bare hostname or IP address");
  }

  const port = positiveInt(env.FETCHFROG_SFTP_PORT, DEFAULT_SFTP_PORT, "FETCHFROG_SFTP_PORT");
  if (port > 65_535) throw new ConfigError("FETCHFROG_SFTP_PORT must be 1-65535");

  const username = value("FETCHFROG_SFTP_USER");
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(username)) {
    throw new ConfigError("FETCHFROG_SFTP_USER must be a plain user name");
  }

  return {
    host,
    port,
    username,
    hostKeySha256: normalizeFingerprint(value("FETCHFROG_SFTP_HOST_KEY_SHA256")),
    privateKey: decodePrivateKey(value("FETCHFROG_SFTP_PRIVATE_KEY_B64")),
    textDirs: parseTextDirs(env.FETCHFROG_SFTP_TEXT_DIRS),
  };
}

/**
 * FETCHFROG_SFTP_TEXT_DIRS: comma-separated directories on the SFTP server (paths as sftp://
 * URIs name them, so inside any chroot), e.g. "/lists/". A missing trailing slash is added.
 * Unset or empty means file text is never returned. "/" is refused: text is for one folder
 * of small lists, never the whole server.
 */
export function parseTextDirs(raw: string | undefined): string[] {
  const dirs = (raw ?? "")
    .split(",")
    .map((d) => d.trim())
    .filter((d) => d.length > 0)
    .map((d) => (d.endsWith("/") ? d : `${d}/`));
  for (const dir of dirs) {
    const parts = dir.split("/").slice(1, -1);
    const ok =
      dir.startsWith("/") &&
      parts.length > 0 &&
      parts.every((p) => p !== "" && p !== "." && p !== ".." && /^[A-Za-z0-9._-]+$/.test(p));
    if (!ok) {
      throw new ConfigError(
        "FETCHFROG_SFTP_TEXT_DIRS must list absolute directories like /lists/ (not /, no '.' or '..')",
      );
    }
  }
  return [...new Set(dirs)];
}

/**
 * Accepts what `ssh-keygen -lf` prints for the key ("SHA256:abc…"), with or without the
 * "SHA256:" prefix and with or without trailing "=" padding. Returns "SHA256:" + 43 chars.
 */
export function normalizeFingerprint(raw: string): string {
  const body = raw.replace(/^SHA256:/i, "").replace(/=+$/, "");
  if (!/^[A-Za-z0-9+/]{43}$/.test(body)) {
    throw new ConfigError(
      "FETCHFROG_SFTP_HOST_KEY_SHA256 must be an OpenSSH SHA256 fingerprint (SHA256: plus 43 characters)",
    );
  }
  return `SHA256:${body}`;
}

/**
 * The private key arrives as `base64 -w0` of the OpenSSH key file (one line, no newlines to
 * mangle in a dashboard). Pasted line breaks or spaces are tolerated. It must be one
 * unencrypted ed25519 private key.
 */
export function decodePrivateKey(raw: string): Buffer {
  const compact = raw.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    throw new ConfigError("FETCHFROG_SFTP_PRIVATE_KEY_B64 must be the key file in base64 (base64 -w0)");
  }
  const pem = Buffer.from(compact, "base64");
  if (!pem.toString("utf8").includes("-----BEGIN OPENSSH PRIVATE KEY-----")) {
    throw new ConfigError("FETCHFROG_SFTP_PRIVATE_KEY_B64 does not decode to an OpenSSH private key");
  }
  const parsed = sshUtils.parseKey(pem);
  if (parsed instanceof Error || Array.isArray(parsed)) {
    // Don't pass the parser's message through: keep anything key-derived out of logs.
    throw new ConfigError(
      "FETCHFROG_SFTP_PRIVATE_KEY_B64 is not a single usable private key (it must have no passphrase)",
    );
  }
  if (parsed.type !== "ssh-ed25519" || !parsed.isPrivateKey()) {
    throw new ConfigError("FETCHFROG_SFTP_PRIVATE_KEY_B64 must be an ed25519 private key");
  }
  return pem;
}
