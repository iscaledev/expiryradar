import {
  datasetVersion,
  lifecycle,
  records,
  useRecords,
  type PublishedLifecycle,
} from '@expiry-radar/lifecycle-data';
import { afterEach, describe, expect, it } from 'vitest';
import { isNewer, LIFECYCLE_URL, loadLifecycle } from '../src/lifecycle.ts';

const published: PublishedLifecycle = {
  datasetVersion: '2099-01-01',
  records: [
    {
      product: 'eks',
      cycle: '9.99',
      standardSupportEnd: '2099-06-01',
      sourceUrl: 'https://docs.aws.amazon.com/eks/',
      verifiedAt: '2099-01-01',
    },
  ],
  latestCli: '9.0.0',
};

function fakeFetch(respond: (signal: AbortSignal) => Promise<Response>) {
  const calls: { url: string; headers: Headers }[] = [];
  const fn: typeof fetch = (input, init) => {
    calls.push({
      url: input instanceof Request ? input.url : input.toString(),
      headers: new Headers(init?.headers),
    });
    return respond(init?.signal as AbortSignal);
  };
  return { fn, calls };
}

describe('loadLifecycle', () => {
  afterEach(() => {
    useRecords(records);
  });

  it('uses the published copy and sends nothing but the User-Agent', async () => {
    const f = fakeFetch(() => Promise.resolve(Response.json(published)));
    const info = await loadLifecycle({ offline: false, version: '0.1.0', fetch: f.fn });
    expect(info).toEqual({ datasetVersion: '2099-01-01', source: 'online', latestCli: '9.0.0' });
    expect(lifecycle('eks', '9.99')?.standardSupportEnd).toBe('2099-06-01');
    expect(f.calls).toHaveLength(1);
    expect(f.calls[0]?.url).toBe(LIFECYCLE_URL);
    expect([...(f.calls[0]?.headers.keys() ?? [])]).toEqual(['user-agent']);
    expect(f.calls[0]?.headers.get('user-agent')).toMatch(/^expiryradar\/0\.1\.0 \(\w+-\w+\)$/);
  });

  it('falls back to the built-in copy on a timeout, an error or a bad file', async () => {
    const builtIn = { datasetVersion, source: 'built-in', latestCli: null };
    const hang = fakeFetch(
      (signal) =>
        new Promise((_, reject) => {
          signal.addEventListener('abort', () => {
            reject(signal.reason as Error);
          });
        }),
    );
    const started = Date.now();
    expect(
      await loadLifecycle({ offline: false, version: '0.1.0', fetch: hang.fn, timeoutMs: 50 }),
    ).toEqual(builtIn);
    expect(Date.now() - started).toBeLessThan(1000);
    for (const res of [
      new Response('nope', { status: 503 }),
      Response.json({ ...published, records: [{ product: 'eks' }] }),
    ]) {
      const f = fakeFetch(() => Promise.resolve(res));
      expect(await loadLifecycle({ offline: false, version: '0.1.0', fetch: f.fn })).toEqual(
        builtIn,
      );
    }
    expect(lifecycle('eks', '9.99')).toBeUndefined();
  });

  it('makes no request at all with --offline', async () => {
    const f = fakeFetch(() => Promise.resolve(Response.json(published)));
    const info = await loadLifecycle({ offline: true, version: '0.1.0', fetch: f.fn });
    expect(info.source).toBe('built-in');
    expect(f.calls).toHaveLength(0);
  });
});

it('isNewer compares x.y.z numerically', () => {
  expect(isNewer('0.10.0', '0.9.1')).toBe(true);
  expect(isNewer('1.0.0', '1.0.0')).toBe(false);
  expect(isNewer('0.9.9', '1.0.0')).toBe(false);
});
