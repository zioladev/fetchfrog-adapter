export interface AdapterConfig {
  token: string;
  allowedHosts: ReadonlySet<string>;
  maxBytes: number;
  timeoutMs: number;
}

export const DEFAULT_MAX_BYTES = 25 * 1024 * 1024; // 25 MiB
export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_REDIRECTS = 5;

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
  };
}
