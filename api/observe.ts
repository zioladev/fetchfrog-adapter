import { isAuthorized } from "../src/auth.js";
import { ConfigError, loadConfig } from "../src/config.js";
import type { ErrorBody } from "../src/contract.js";
import { observe, type ObserveDeps } from "../src/observe.js";

const JSON_HEADERS = { "cache-control": "no-store" } as const;

function error(status: number, body: ErrorBody, extra: Record<string, string> = {}): Response {
  return Response.json(body, { status, headers: { ...JSON_HEADERS, ...extra } });
}

/**
 * POST /api/observe
 *   Authorization: Bearer <FETCHFROG_ADAPTER_TOKEN>
 *   { "uri": "https://assets.example.com/campaign/hero-banner.png" }
 *   optional: "include_text": true (SFTP files under FETCHFROG_SFTP_TEXT_DIRS only)
 *
 * 200 → an Observation (check `status`, not the HTTP code, for observed vs unable_to_read)
 * 400 / 401 / 405 / 500 → ErrorBody (the request itself was rejected; nothing was observed)
 */
export async function handle(
  request: Request,
  env: Record<string, string | undefined> = process.env,
  deps?: ObserveDeps,
): Promise<Response> {
  let config;
  try {
    config = loadConfig(env);
  } catch (err) {
    // Log the specific problem for the deployer; don't tell callers which env var is wrong.
    console.error("fetchfrog-adapter misconfigured:", err instanceof ConfigError ? err.message : err);
    return error(500, { error: "misconfigured" });
  }

  // Auth before anything else, so unauthenticated callers learn nothing about the endpoint.
  if (!isAuthorized(request.headers.get("authorization"), config.token)) {
    return error(401, { error: "unauthorized" }, { "www-authenticate": "Bearer" });
  }

  if (request.method !== "POST") {
    return error(405, { error: "method_not_allowed" }, { allow: "POST" });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return error(400, { error: "bad_request", detail: "body must be JSON" });
  }
  const uri = (body as { uri?: unknown } | null)?.uri;
  if (typeof uri !== "string" || uri.trim() === "" || uri.length > 4096) {
    return error(400, { error: "bad_request", detail: "body must be {\"uri\": \"https://…\"}" });
  }
  // Optional and opt-in. Absent means false, and the response keeps the original v1 shape.
  const includeText = (body as { include_text?: unknown }).include_text;
  if (includeText !== undefined && typeof includeText !== "boolean") {
    return error(400, { error: "bad_request", detail: "include_text must be true or false" });
  }

  const observation = await observe(uri.trim(), config, deps, { includeText: includeText === true });
  return Response.json(observation, { status: 200, headers: JSON_HEADERS });
}

// Vercel Node.js runtime, Web-signature handler.
export default {
  fetch(request: Request): Promise<Response> {
    return handle(request);
  },
};
