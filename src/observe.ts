import { createHash } from "node:crypto";
import type { AdapterConfig } from "./config.js";
import { MAX_REDIRECTS } from "./config.js";
import { CONTRACT_VERSION, type Observation, type SizeBasis, type UnableReason } from "./contract.js";
import { defaultSftpDeps, observeSftp, type SftpDeps } from "./sftp.js";
import { omitted } from "./text.js";

export interface ObserveDeps {
  fetch: typeof globalThis.fetch;
  now: () => Date;
  /** DNS + TCP for sftp:// observations. Defaults to the real network. */
  sftp?: SftpDeps;
}

const defaultDeps: ObserveDeps = {
  fetch: (...args) => globalThis.fetch(...args),
  now: () => new Date(),
  sftp: defaultSftpDeps,
};

interface SizeSeen {
  observed_size: number;
  size_basis: SizeBasis;
}

class Unable extends Error {
  constructor(
    readonly reason: UnableReason,
    readonly detail: string,
    readonly size?: SizeSeen,
  ) {
    super(detail);
  }
}

/** Throws Unable unless `url` is https, on an allowlisted host, default port, no credentials. */
function assertAllowed(url: URL, config: AdapterConfig, asRedirect: boolean): void {
  if (url.protocol !== "https:") {
    throw new Unable(
      asRedirect ? "redirect_not_allowed" : "scheme_not_allowed",
      `${asRedirect ? "redirect to " : ""}${url.protocol} is not allowed; https${asRedirect ? "" : " (or a configured sftp server)"} only`,
    );
  }
  const host = url.hostname.toLowerCase();
  const offList =
    !config.allowedHosts.has(host) || url.port !== "" || url.username !== "" || url.password !== "";
  if (offList) {
    throw new Unable(
      asRedirect ? "redirect_not_allowed" : "host_not_allowed",
      `${asRedirect ? "redirect to " : ""}${url.host} is not on the allowlist`,
    );
  }
}

function isRedirect(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

export interface ObserveOptions {
  /**
   * Ask for the file's text too (Observation.text). Only SFTP reads under
   * FETCHFROG_SFTP_TEXT_DIRS can return it; every other read answers text: null.
   * When false (the default) the observation has no text keys at all.
   */
  includeText?: boolean;
}

/**
 * Observe one artifact: fetch it, hash the exact bytes received, report.
 * https:// goes through the allowlisted fetch below; sftp:// goes to the pinned SFTP
 * server (src/sftp.ts) when one is configured, and is refused otherwise.
 * Never throws for upstream problems; those come back as status "unable_to_read".
 */
export async function observe(
  artifactUri: string,
  config: AdapterConfig,
  deps: ObserveDeps = defaultDeps,
  options: ObserveOptions = {},
): Promise<Observation> {
  const includeText = options.includeText === true;
  if (!includeText) return observeOnce(artifactUri, config, deps, false);
  const o = await observeOnce(artifactUri, config, deps, true);
  // SFTP fills in its own text keys. Anything else (https, or a refusal before any read)
  // never returns text, so say why.
  if ("text" in o) return o;
  return { ...o, ...omitted(o.status === "observed" ? "not_allowed" : "not_observed") };
}

async function observeOnce(
  artifactUri: string,
  config: AdapterConfig,
  deps: ObserveDeps,
  includeText: boolean,
): Promise<Observation> {
  let resolvedUri: string | null = null;

  const unable = (reason: UnableReason, detail: string, size?: SizeSeen): Observation => ({
    contract: CONTRACT_VERSION,
    status: "unable_to_read",
    reason,
    reason_detail: detail,
    artifact_uri: artifactUri,
    resolved_uri: null,
    sha256: null,
    byte_count: null,
    observed_size: size?.observed_size ?? null,
    size_basis: size?.size_basis ?? null,
    observed_at: deps.now().toISOString(),
  });

  let url: URL;
  try {
    url = new URL(artifactUri);
  } catch {
    return unable("invalid_uri", "not a parseable absolute URI");
  }

  if (url.protocol === "sftp:") {
    if (config.sftp === null) {
      return unable("scheme_not_allowed", "sftp: is not configured on this adapter; https only");
    }
    return observeSftp(
      artifactUri,
      url,
      { ...config, sftp: config.sftp },
      deps.now,
      deps.sftp ?? defaultSftpDeps,
      includeText,
    );
  }

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, config.timeoutMs);

  try {
    assertAllowed(url, config, false);

    let response: Response | undefined;
    for (let hop = 0; ; hop++) {
      response = await deps.fetch(url, {
        method: "GET",
        redirect: "manual", // follow by hand so every hop is checked against the allowlist
        signal: controller.signal,
        cache: "no-store",
        headers: {
          accept: "*/*",
          "accept-encoding": "identity",
          "user-agent": "fetchfrog-adapter/0.1",
        },
      });

      if (!isRedirect(response.status)) break;

      await response.body?.cancel().catch(() => {});
      if (hop + 1 > MAX_REDIRECTS) {
        throw new Unable("too_many_redirects", `more than ${MAX_REDIRECTS} redirects`);
      }
      const location = response.headers.get("location");
      if (!location) {
        throw new Unable("upstream_http_error", `HTTP ${response.status} without a Location header`);
      }
      let next: URL;
      try {
        next = new URL(location, url);
      } catch {
        throw new Unable("redirect_not_allowed", "redirect Location is not a valid URI");
      }
      assertAllowed(next, config, true);
      url = next;
    }

    if (response.status < 200 || response.status > 299) {
      await response.body?.cancel().catch(() => {});
      throw new Unable("upstream_http_error", `source answered HTTP ${response.status}`);
    }

    // Fast reject on an honest Content-Length. This only ever refuses early;
    // the hash and byte count below always come from the bytes themselves.
    const declared = Number(response.headers.get("content-length"));
    if (Number.isSafeInteger(declared) && declared > config.maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new Unable("oversized", `source declares ${declared} bytes; limit is ${config.maxBytes}`, {
        observed_size: declared,
        size_basis: "declared",
      });
    }

    resolvedUri = url.toString();
    // The hash is only finalised after the whole body is read within the cap.
    // Any early exit (oversized, timeout, broken stream) discards it: a partial
    // or truncated file is never hashed into a result.
    const hash = createHash("sha256");
    let byteCount = 0;

    if (response.body) {
      const reader = response.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        byteCount += value.byteLength;
        if (byteCount > config.maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Unable("oversized", `passed the ${config.maxBytes}-byte limit while reading; stopped`, {
            observed_size: byteCount,
            size_basis: "at_least",
          });
        }
        hash.update(value);
      }
    }

    return {
      contract: CONTRACT_VERSION,
      status: "observed",
      reason: null,
      reason_detail: null,
      artifact_uri: artifactUri,
      resolved_uri: resolvedUri,
      sha256: hash.digest("hex"),
      byte_count: byteCount,
      observed_size: null,
      size_basis: null,
      observed_at: deps.now().toISOString(),
    };
  } catch (err) {
    if (err instanceof Unable) return unable(err.reason, err.detail, err.size);
    if (timedOut) return unable("timeout", `no complete read within ${config.timeoutMs} ms`);
    // Node's fetch says only "fetch failed"; the useful part (DNS, TLS, reset) is on `cause`.
    const cause = err instanceof Error && err.cause instanceof Error ? `: ${err.cause.message}` : "";
    const message = err instanceof Error ? `${err.message}${cause}` : String(err);
    return unable("fetch_failed", message.slice(0, 200));
  } finally {
    clearTimeout(timer);
  }
}
