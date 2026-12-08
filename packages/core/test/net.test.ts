import { describe, expect, it } from 'vitest';
import {
  isBlockedAddress,
  parseHost,
  resolvePublic,
  SsrfError,
  type LookupFn,
} from '../src/net.ts';

const PORTS = [443, 8443];
const dns: Record<string, string[]> = {
  'example.com': ['93.184.215.14'],
  localhost: ['127.0.0.1'],
  'rebind.example': ['93.184.215.14', '127.0.0.1'], // one public + one private answer
  'v6only.example': ['2606:4700::1'],
  'internal.example': ['fd00:ec2::254'],
};
const lookup: LookupFn = (h) =>
  Promise.resolve(
    (dns[h] ?? []).map((address) => ({ address, family: address.includes(':') ? 6 : 4 })),
  );

const resolve = (host: string, port = 443) =>
  resolvePublic(host, port, { allowedPorts: PORTS, lookup });

describe('SSRF guard', () => {
  it.each([
    // loopback in every IPv4 spelling a URL parser accepts
    '127.0.0.1',
    '127.1',
    '2130706433',
    '0x7f000001',
    '0x7f.1',
    '017700000001',
    '0177.0.0.1',
    '0',
    '0.0.0.0',
    // private, CGNAT, link-local/metadata, multicast, reserved
    '10.0.0.1',
    '172.31.255.1',
    '192.168.1.1',
    '100.64.0.1',
    '169.254.169.254',
    '224.0.0.1',
    '255.255.255.255',
    '198.18.0.1',
    // IPv6 forms
    '[::1]',
    '[0:0:0:0:0:0:0:1]',
    '[::]',
    '[::ffff:127.0.0.1]',
    '[::ffff:7f00:1]',
    '[::ffff:a9fe:a9fe]',
    '[fd00:ec2::254]',
    '[fe80::1]',
    '[ff02::1]',
    '[64:ff9b::7f00:1]',
    '[2002:7f00:1::]',
    '[2001:db8::1]',
    // names resolving to internal addresses, incl. a rebinding-style mixed answer
    'localhost',
    'rebind.example',
    'internal.example',
  ])('blocks %s', async (host) => {
    await expect(resolve(host)).rejects.toBeInstanceOf(SsrfError);
  });

  it.each([
    'user@example.com',
    'example.com/path',
    'example.com#x',
    'example.com?q',
    'a b',
    '',
    'nx.example',
  ])('rejects malformed or unresolvable input %j', async (host) => {
    await expect(resolve(host)).rejects.toBeInstanceOf(SsrfError);
  });

  it('rejects ports outside the ops allow-list', async () => {
    await expect(resolve('example.com', 22)).rejects.toThrow('port 22 not allowed');
  });

  it('pins the vetted address and keeps the hostname for SNI', async () => {
    expect(await resolve('Example.COM', 8443)).toEqual({
      hostname: 'example.com',
      address: '93.184.215.14',
      family: 4,
    });
    expect(await resolve('v6only.example')).toMatchObject({ address: '2606:4700::1', family: 6 });
    expect(await resolve('93.184.215.14')).toMatchObject({ address: '93.184.215.14' });
  });

  it('normalizes numeric hosts like a URL parser does', () => {
    expect(parseHost('2130706433')).toBe('127.0.0.1');
    expect(parseHost('[::FFFF:127.0.0.1]')).toBe('::ffff:7f00:1');
    expect(isBlockedAddress('8.8.8.8')).toBe(false);
    expect(isBlockedAddress('not-an-ip')).toBe(true);
  });
});
