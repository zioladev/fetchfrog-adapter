import net from "node:net";

/**
 * Addresses the adapter must never connect to: loopback, private, link-local, CGNAT,
 * documentation, benchmarking, multicast and reserved ranges.
 */
const BLOCKED = new net.BlockList();
for (const [prefix, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  BLOCKED.addSubnet(prefix, bits, "ipv4");
}
for (const [prefix, bits] of [
  ["::", 128],
  ["::1", 128],
  ["64:ff9b::", 96],
  ["100::", 64],
  ["2001:db8::", 32],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
] as const) {
  BLOCKED.addSubnet(prefix, bits, "ipv6");
}

/**
 * IPv4-mapped IPv6 (::ffff:a.b.c.d) is refused outright: it could smuggle a private IPv4
 * past the v6 rules, and real DNS answers don't use it. Kept in its own list because
 * Node's BlockList also matches plain IPv4 addresses against a ::ffff:0:0/96 rule.
 */
const MAPPED = new net.BlockList();
MAPPED.addSubnet("::ffff:0:0", 96, "ipv6");

/** True only for a syntactically valid IP that isn't in any blocked range. */
export function isPublicAddress(address: string): boolean {
  const family = net.isIP(address);
  if (family === 0) return false;
  if (family === 6 && MAPPED.check(address, "ipv6")) return false;
  return !BLOCKED.check(address, family === 4 ? "ipv4" : "ipv6");
}

export type Lookup = (host: string) => Promise<string[]>;

export class AddressRefused extends Error {}

/**
 * Resolve once, refuse if ANY answer is non-public, and return the address to dial.
 * The caller connects to this exact address, so a second DNS answer can't swap in a
 * private one between the check and the connect (no DNS rebinding window).
 * Prefers IPv4 because that's what the North Pole VM has.
 */
export async function resolvePublic(host: string, lookup: Lookup): Promise<string> {
  const addresses = net.isIP(host) ? [host] : await lookup(host);
  if (addresses.length === 0) throw new AddressRefused(`${host} did not resolve`);
  const bad = addresses.find((a) => !isPublicAddress(a));
  if (bad) throw new AddressRefused(`${host} resolves to non-public address ${bad}`);
  return addresses.find((a) => net.isIPv4(a)) ?? (addresses[0] as string);
}
