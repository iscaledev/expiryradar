import { createServer, type Server } from 'node:tls';
import { DEFAULT_SETTINGS, runCollectors, type CollectContext } from '@expiry-radar/core';
import { generate } from 'selfsigned';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  probeTls,
  rdapDomainCollector,
  resetRdapCache,
  tlsEndpointCollector,
} from '../src/external.ts';

const ctx = (targets: CollectContext['targets']): CollectContext => ({
  now: new Date(),
  settings: DEFAULT_SETTINGS,
  targets,
});

describe('ext.tls.endpoint', () => {
  let server: Server;
  let port = 0;
  const notAfter = new Date(Date.now() + 20 * 86_400_000);

  beforeAll(async () => {
    // Generated at test time: no private key ever lands in the repo.
    const pems = await generate([{ name: 'commonName', value: 'localhost' }], {
      notAfterDate: notAfter,
      extensions: [{ name: 'subjectAltName', altNames: [{ type: 2, value: 'localhost' }] }],
    });
    server = createServer({ key: pems.private, cert: pems.cert }, (s) => s.end());
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as { port: number }).port;
  });
  afterAll(() => {
    server.close();
  });

  it('reads leaf expiry, chain validity and hostname match from the pinned address', async () => {
    const info = await probeTls({ hostname: 'localhost', address: '127.0.0.1', family: 4 }, port);
    expect(Math.abs(info.notAfter.getTime() - notAfter.getTime())).toBeLessThan(2000);
    expect(info.chainValid).toBe(false); // self-signed
    expect(info.hostnameMatch).toBe(true);
    const other = await probeTls(
      { hostname: 'example.com', address: '127.0.0.1', family: 4 },
      port,
    );
    expect(other.hostnameMatch).toBe(false);
  });

  it('never connects to internal destinations; surfaces them as findings', async () => {
    const c = tlsEndpointCollector({ allowedPorts: [port, 443] });
    const [run] = await runCollectors([
      {
        collector: c,
        ctx: ctx([
          { kind: 'tls', host: '127.0.0.1', port },
          { kind: 'tls', host: '169.254.169.254', port: 443 },
          { kind: 'tls', host: 'example.com', port: 22 },
        ]),
        region: null,
      },
    ]);
    expect(run?.status).toBe('succeeded');
    expect(run?.drafts.map((d) => [d.resourceRef.id, d.dueAt, d.modifiers[0]])).toEqual([
      [`127.0.0.1:${String(port)}`, null, 'blocked_destination'],
      ['169.254.169.254:443', null, 'blocked_destination'],
      ['example.com:22', null, 'blocked_destination'],
    ]);
  });
});

describe('ext.domain.rdap', () => {
  const calls: string[] = [];
  const fakeFetch: typeof fetch = (input) => {
    const url = input instanceof Request ? input.url : String(input);
    calls.push(url);
    const json = (body: unknown, status = 200) =>
      Promise.resolve(new Response(JSON.stringify(body), { status }));
    if (url.includes('data.iana.org')) {
      return json({
        services: [
          [
            ['com', 'net'],
            ['http://insecure.example/', 'https://rdap.example/'],
          ],
        ],
      });
    }
    if (url.endsWith('/domain/example.com')) {
      return json({
        status: ['client transfer prohibited'],
        events: [{ eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' }],
      });
    }
    if (url.endsWith('/domain/quiet.net')) return json({ events: [] });
    if (url.endsWith('/domain/busy.net')) return json({}, 429);
    return json({}, 404);
  };

  beforeEach(() => {
    resetRdapCache();
    calls.length = 0;
  });

  it('reads the expiration event and flags unsupported / missing data instead of failing', async () => {
    const [run] = await runCollectors([
      {
        collector: rdapDomainCollector({ fetch: fakeFetch }),
        ctx: ctx([
          { kind: 'domain', host: 'Example.COM' },
          { kind: 'domain', host: 'nope.com' },
          { kind: 'domain', host: 'quiet.net' },
          { kind: 'domain', host: 'site.zz' },
        ]),
        region: null,
      },
    ]);
    expect(run?.status).toBe('succeeded');
    expect(
      run?.drafts.map((d) => [d.resourceRef.id, d.dueAt?.toISOString() ?? null, d.modifiers]),
    ).toEqual([
      ['example.com', '2027-08-13T04:00:00.000Z', []],
      ['nope.com', null, ['not_registered']],
      ['quiet.net', null, ['expiry_not_published']],
      ['site.zz', null, ['rdap_unsupported']],
    ]);
    expect(calls.filter((u) => u.includes('iana')).length).toBe(1); // bootstrap cached
    expect(calls.some((u) => u.startsWith('http://'))).toBe(false); // https servers only
  });

  it('fails the run on rate limiting (retried next scan) and caches results', async () => {
    const c = rdapDomainCollector({ fetch: fakeFetch });
    const [busy] = await runCollectors([
      { collector: c, ctx: ctx([{ kind: 'domain', host: 'busy.net' }]), region: null },
    ]);
    expect(busy).toMatchObject({ status: 'failed', errorKind: 'throttled' });

    await runCollectors([
      { collector: c, ctx: ctx([{ kind: 'domain', host: 'example.com' }]), region: null },
    ]);
    const before = calls.length;
    await runCollectors([
      { collector: c, ctx: ctx([{ kind: 'domain', host: 'example.com' }]), region: null },
    ]);
    expect(calls.length).toBe(before);
  });
});
