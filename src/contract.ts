/**
 * The observation contract.
 *
 * This is the one shape the adapter ever returns for an observation, and the
 * shape Forge reads. HTTPS (slice 1a) and SFTP (slice 1b) observations share it;
 * only the `artifact_uri` / `resolved_uri` scheme differs (https:// vs sftp://).
 *
 * The adapter reports what it saw. It never says whether that matches anything.
 * There is deliberately no verdict, match, or expected-hash field here.
 */

export const CONTRACT_VERSION = "fetchfrog.observation/v1" as const;

export type ObservationStatus = "observed" | "unable_to_read";

/**
 * How `observed_size` was learned, on an "oversized" result.
 * - "declared": the source's Content-Length, reported before any body was read.
 * - "at_least": bytes actually received before the adapter stopped reading.
 *   The real file is this big or bigger; this is never the file's exact size.
 */
export type SizeBasis = "declared" | "at_least";

/** Machine-readable reasons an artifact could not be read. */
export type UnableReason =
  | "invalid_uri" //            not a parseable absolute URI
  | "scheme_not_allowed" //     anything other than https (or sftp, when SFTP is configured)
  | "host_not_allowed" //       host is not in FETCHFROG_ALLOWED_HOSTS / is not FETCHFROG_SFTP_HOST / resolves to a non-public address
  | "redirect_not_allowed" //   a redirect pointed off the allowlist or off https
  | "too_many_redirects" //     more than MAX_REDIRECTS hops
  | "upstream_http_error" //    the source answered with a non-2xx status
  | "oversized" //              artifact is bigger than FETCHFROG_MAX_BYTES; not hashed
  | "timeout" //                the whole read exceeded FETCHFROG_FETCH_TIMEOUT_MS
  | "host_key_mismatch" //      SFTP: server's host key is not the pinned ed25519 key (checked before login)
  | "auth_failed" //            SFTP: server refused the adapter's key login
  | "file_not_found" //         SFTP: no such file, or the path is not a regular file
  | "incomplete_read" //        SFTP: bytes read didn't add up to the file's size; nothing hashed
  | "fetch_failed"; //          network/TLS/DNS failure, or the body stream broke

export interface Observation {
  /** Contract identifier. Bump only on a breaking change. */
  contract: typeof CONTRACT_VERSION;
  status: ObservationStatus;
  /** Null when status is "observed". */
  reason: UnableReason | null;
  /** Short human-readable detail for logs and demos. Never parse this. */
  reason_detail: string | null;
  /** The artifact identity: the URI the caller asked the adapter to observe, as received. */
  artifact_uri: string;
  /** Where the bytes actually came from after any (allowlisted) redirects. Null if nothing was read. */
  resolved_uri: string | null;
  /** Lowercase hex SHA-256 of the exact bytes read. Null unless observed. */
  sha256: string | null;
  /** Number of bytes hashed. Null unless observed. */
  byte_count: number | null;
  /**
   * Size seen when the artifact was too big to hash. Set only when reason is
   * "oversized"; null otherwise. Read it together with `size_basis`.
   */
  observed_size: number | null;
  /** How `observed_size` was learned. Set only when reason is "oversized". */
  size_basis: SizeBasis | null;
  /** When the read finished (or failed), ISO 8601 UTC with milliseconds. */
  observed_at: string;
  /**
   * Opt-in. Present only when the request sent "include_text": true; then it is always
   * present, alongside `text_omitted`. The UTF-8 text of exactly the bytes hashed into
   * `sha256`, or null when it isn't returned (see `text_omitted`). Requests without
   * "include_text" get no `text` key at all, so their responses are unchanged.
   */
  text?: string | null;
  /** Opt-in, with `text`. Null when `text` is a string; otherwise why it's null. */
  text_omitted?: TextOmitted | null;
}

/**
 * Why an opt-in `text` is null.
 * - "not_observed": the adapter couldn't read the file (status is "unable_to_read").
 * - "not_allowed":  the file isn't under a directory in FETCHFROG_SFTP_TEXT_DIRS (or it was an https read).
 * - "too_large":    the file is over TEXT_MAX_BYTES (8,000 bytes). It is still hashed as usual.
 * - "not_text":     the bytes aren't valid UTF-8, or hold control characters other than tab, LF and CR.
 */
export type TextOmitted = "not_observed" | "not_allowed" | "too_large" | "not_text";

/** Request body for POST /api/observe. */
export interface ObserveRequest {
  /**
   * The artifact to observe: an https:// URL on an allowlisted host, or an
   * sftp://<FETCHFROG_SFTP_HOST>/path URI when SFTP is configured.
   */
  uri: string;
  /** Optional. true asks for the file's text as well (see Observation.text). Default false. */
  include_text?: boolean;
}

/** Non-observation errors (bad auth, bad request body, wrong method, misconfiguration). */
export interface ErrorBody {
  error: "unauthorized" | "bad_request" | "method_not_allowed" | "misconfigured";
  detail?: string;
}
