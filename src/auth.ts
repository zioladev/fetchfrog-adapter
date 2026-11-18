import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Constant-time bearer check. Both sides are hashed first so the comparison is
 * fixed-length and doesn't leak the token's length through timing.
 */
export function isAuthorized(authorizationHeader: string | null, expectedToken: string): boolean {
  if (!authorizationHeader) return false;
  const match = /^Bearer\s+(.+)$/i.exec(authorizationHeader.trim());
  if (!match || !match[1]) return false;
  const given = createHash("sha256").update(match[1], "utf8").digest();
  const expected = createHash("sha256").update(expectedToken, "utf8").digest();
  return timingSafeEqual(given, expected);
}
