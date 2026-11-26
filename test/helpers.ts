import type { AdapterConfig } from "../src/config.js";
import type { ObserveDeps } from "../src/observe.js";

export const TOKEN = "test-token-0123456789abcdef";
export const FIXED_NOW = new Date("2026-11-18T05:00:00.000Z");

export const ENV = {
  FETCHFROG_ADAPTER_TOKEN: TOKEN,
  FETCHFROG_ALLOWED_HOSTS: "assets.example.com, Feeds.Example.org",
  FETCHFROG_MAX_BYTES: "1024",
  FETCHFROG_FETCH_TIMEOUT_MS: "200",
};

export const CONFIG: AdapterConfig = {
  token: TOKEN,
  allowedHosts: new Set(["assets.example.com", "feeds.example.org"]),
  maxBytes: 1024,
  timeoutMs: 200,
  sftp: null,
};

type Route = (url: URL, init?: RequestInit) => Response | Promise<Response>;

/** A fake fetch keyed by full URL. Records every URL requested. */
export function fakeFetch(routes: Record<string, Route>) {
  const calls: string[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    calls.push(url.toString());
    const route = routes[url.toString()];
    if (!route) throw new TypeError(`fetch failed: no route for ${url}`);
    return route(url, init);
  }) as typeof globalThis.fetch;
  const deps: ObserveDeps = { fetch, now: () => FIXED_NOW };
  return { deps, calls };
}

export const bytes = (s: string) => new TextEncoder().encode(s);

/** A body delivered in several chunks, so hashing is exercised across chunk boundaries. */
export function chunked(...parts: string[]): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      for (const p of parts) controller.enqueue(bytes(p));
      controller.close();
    },
  });
}
