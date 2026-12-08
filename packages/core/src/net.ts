import { lookup as dnsLookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

/**
 * SSRF guard for user-supplied hosts (TLS endpoints, webhooks). Resolve once, reject if ANY
 * address is non-public, then connect to the vetted address (pinning) with SNI = hostname,
 * so a DNS answer can't change between the check and the connection (rebinding).
 */

const blocked = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], // "this network"
  ['10.0.0.0', 8],
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8],
  ['169.254.0.0', 16], // link-local, incl. 169.254.169.254 metadata
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + broadcast
] as const) {
  blocked.addSubnet(net, prefix, 'ipv4');
}
for (const [net, prefix] of [
  ['::', 96], // unspecified, loopback, IPv4-compatible
  // No ::ffff:0:0/96 rule: BlockList matches IPv4-mapped addresses against the IPv4 rules
  // (and an IPv6 rule for that range would block every IPv4 address).
  ['64:ff9b::', 96], // NAT64
  ['64:ff9b:1::', 48],
  ['100::', 64], // discard
  ['2001::', 23], // IETF special-purpose incl. Teredo
  ['2001:db8::', 32],
  ['2002::', 16], // 6to4
  ['fc00::', 7], // ULA, incl. fd00:ec2::254 metadata
  ['fe80::', 10], // link-local
  ['fec0::', 10], // site-local (deprecated)
  ['ff00::', 8], // multicast
] as const) {
  blocked.addSubnet(net, prefix, 'ipv6');
}

export class SsrfError extends Error {
  override name = 'SsrfBlocked';
}

/** Address families are re-derived; IPv4-mapped IPv6 is checked as IPv4 too. */
export function isBlockedAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return blocked.check(address, 'ipv4');
  if (family !== 6) return true;
  const canonical = new URL(`http://[${address}]`).hostname.slice(1, -1); // WHATWG canonical form
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical);
  if (mapped) {
    const n = (parseInt(mapped[1] ?? '0', 16) << 16) | parseInt(mapped[2] ?? '0', 16);
    const v4 = [24, 16, 8, 0].map((s) => String((n >>> s) & 255)).join('.');
    return isBlockedAddress(v4);
  }
  return blocked.check(canonical, 'ipv6');
}

/**
 * Normalizes a user-entered host the way browsers/clients would: decimal, octal and hex IPv4
 * forms (2130706433, 0177.0.0.1, 0x7f.1) all become dotted quads. Rejects anything with
 * userinfo, path, query or fragment.
 */
export function parseHost(input: string): string {
  if (!input || /[/@?#\\\s]/.test(input)) throw new SsrfError('invalid host');
  let hostname: string;
  try {
    hostname = new URL(`https://${input}`).hostname;
  } catch {
    throw new SsrfError('invalid host');
  }
  return hostname.startsWith('[') ? hostname.slice(1, -1) : hostname;
}

export type LookupFn = (
  hostname: string,
) => Promise<readonly { address: string; family: number }[]>;

const systemLookup: LookupFn = (hostname) => dnsLookup(hostname, { all: true, verbatim: true });

export interface VettedTarget {
  hostname: string; // for SNI / Host header / certificate checks
  address: string; // connect here, never re-resolve
  family: 4 | 6;
}

export async function resolvePublic(
  host: string,
  port: number,
  opts: { allowedPorts: readonly number[]; lookup?: LookupFn },
): Promise<VettedTarget> {
  if (!opts.allowedPorts.includes(port)) throw new SsrfError(`port ${String(port)} not allowed`);
  const hostname = parseHost(host);
  const literal = isIP(hostname);
  const addresses = literal
    ? [{ address: hostname, family: literal }]
    : await (opts.lookup ?? systemLookup)(hostname);
  const first = addresses[0];
  if (!first || addresses.some((a) => isBlockedAddress(a.address))) {
    throw new SsrfError('destination is not a public address');
  }
  return { hostname, address: first.address, family: first.family === 6 ? 6 : 4 };
}

/** Ops-configurable (env), never tenant-configurable. */
export const DEFAULT_ALLOWED_PORTS = [443, 8443, 465, 636, 993, 995] as const;
