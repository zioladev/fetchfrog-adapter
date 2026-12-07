/**
 * Opt-in file text ("include_text": true).
 *
 * Fetch Frog's Forge app can ask for the text of a small file it observed, so it can say
 * which lines changed (for example, which gifts were added to a kid's list) after the hash
 * has already decided the verdict. The adapter still never judges: it only hands back the
 * text of the exact bytes it hashed, and only when every one of these holds:
 *
 *   - the caller asked for it,
 *   - the read was an SFTP read under a directory listed in FETCHFROG_SFTP_TEXT_DIRS,
 *   - the whole file is at most TEXT_MAX_BYTES,
 *   - the bytes are valid UTF-8 with no control characters other than tab, LF and CR.
 *
 * Otherwise `text` is null and `text_omitted` says which rule stopped it.
 */
import type { TextOmitted } from "./contract.js";

/**
 * Largest file whose text is returned. Matches the 8,000-byte cap Fetch Frog's Forge app
 * puts on an approved list, so any list that could have been approved fits.
 */
export const TEXT_MAX_BYTES = 8_000;

export interface TextResult {
  text: string | null;
  text_omitted: TextOmitted | null;
}

export const omitted = (why: TextOmitted): TextResult => ({ text: null, text_omitted: why });

/** True when `path` (an already-checked absolute SFTP path) sits under one of `dirs`. */
export function textAllowedFor(path: string, dirs: readonly string[]): boolean {
  return dirs.some((dir) => path.startsWith(dir) && path.length > dir.length);
}

// C0 controls and DEL, except tab (09), LF (0A) and CR (0D).
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

/**
 * Decodes the exact bytes that were hashed. Lossless on purpose: a byte-order mark and CR
 * characters are kept, so the returned text re-encodes to the same bytes (and the same
 * SHA-256) the observation reports.
 */
export function decodeText(bytes: Uint8Array): TextResult {
  if (bytes.byteLength > TEXT_MAX_BYTES) return omitted("too_large");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return omitted("not_text");
  }
  if (CONTROL.test(text)) return omitted("not_text");
  return { text, text_omitted: null };
}
