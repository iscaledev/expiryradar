import { describe, expect, it } from 'vitest';
import { Type } from 'typebox';
import {
  classifyAwsError,
  DEFAULT_SETTINGS,
  fingerprint,
  ownerOf,
  requiredPermissions,
  runCollectors,
  type Collector,
  type FindingDraft,
  type InsightModule,
} from '../src/index.ts';

const err = (name: string, httpStatusCode?: number) =>
  Object.assign(new Error(name), { name, $metadata: { httpStatusCode } });

describe('classifyAwsError', () => {
  it.each([
    ['AccessDeniedException', 400, 'access_denied'],
    ['AccessDenied', 403, 'access_denied'],
    ['UnauthorizedOperation', 403, 'access_denied'],
    ['AuthorizationErrorException', 403, 'access_denied'],
    ['SomethingForbidden', 403, 'access_denied'],
    ['ThrottlingException', 400, 'throttled'],
    ['RequestLimitExceeded', 503, 'throttled'],
    ['TooManyRequestsException', 429, 'throttled'],
    ['UnrecognizedClientException', 400, 'not_available'],
    ['OptInRequired', 403, 'not_available'],
    ['InternalFailure', 500, 'other'],
  ] as const)('%s (%d) -> %s', (name, status, kind) => {
    expect(classifyAwsError(err(name, status))).toEqual({ kind, code: name });
  });

  it('handles network errors and junk', () => {
    expect(classifyAwsError({ code: 'ENOTFOUND' }).kind).toBe('not_available');
    expect(classifyAwsError(undefined)).toEqual({ kind: 'other', code: 'Unknown' });
  });
});

describe('requiredPermissions', () => {
  it('unions, de-duplicates and sorts actions for one provider', () => {
    const stub = { detailsSchema: Type.Object({}), collect: async function* () {} };
    const m: InsightModule = {
      id: 'm',
      version: '1',
      defaultSchedule: '0 3 * * *',
      collectors: [
        {
          ...stub,
          id: 'a',
          provider: 'aws',
          regional: true,
          permissions: ['b:List', 'a:Describe'],
        },
        { ...stub, id: 'b', provider: 'aws', regional: true, permissions: ['a:Describe'] },
        { ...stub, id: 'c', provider: 'external', regional: false, permissions: ['x:y'] },
      ],
    };
    expect(requiredPermissions([m], 'aws')).toEqual(['a:Describe', 'b:List']);
  });
});

describe('fingerprint', () => {
  const base = {
    collectorId: 'aws.acm.certificate',
    resourceRef: {
      provider: 'aws' as const,
      accountId: '1',
      region: 'eu-north-1',
      type: 'acm:certificate',
      id: 'arn:x',
    },
    generation: '2027-01-01',
  };
  it('is stable for the same resource+generation and changes on renewal', () => {
    expect(fingerprint(base)).toBe(fingerprint({ ...base, resourceRef: { ...base.resourceRef } }));
    expect(fingerprint({ ...base, generation: '2028-01-01' })).not.toBe(fingerprint(base));
    expect(fingerprint(base)).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('runCollectors', () => {
  const ctx = { now: new Date(), settings: DEFAULT_SETTINGS };
  const draft = (id: string): FindingDraft => ({
    kind: 'expiry',
    collectorId: 'ok',
    resourceRef: { provider: 'aws', type: 't', id },
    dueAt: null,
    generation: '1',
    modifiers: [],
    details: { n: 1 },
  });
  const collector = (id: string, collect: Collector['collect']): Collector => ({
    id,
    provider: 'aws',
    regional: true,
    permissions: [],
    detailsSchema: Type.Object({ n: Type.Number() }, { additionalProperties: false }),
    collect,
  });

  it('isolates failures per collector and region; never throws; reports each run', async () => {
    const seen: string[] = [];
    const runs = await runCollectors(
      [
        {
          collector: collector('ok', async function* () {
            yield draft('a');
            yield draft('b');
          }),
          ctx,
          region: 'eu-north-1',
        },
        {
          collector: collector('denied', async function* () {
            yield* [];
            throw Object.assign(new Error('x'), { name: 'AccessDeniedException' });
          }),
          ctx,
          region: 'eu-north-1',
        },
        {
          collector: collector('buggy', async function* () {
            yield { ...draft('c'), details: { n: 'not a number', extra: true } };
          }),
          ctx,
          region: null,
        },
      ],
      4,
      (run) => seen.push(`${run.collectorId}:${run.status}`),
    );
    expect(runs.map((r) => [r.collectorId, r.status, r.errorKind, r.drafts.length])).toEqual([
      ['ok', 'succeeded', undefined, 2],
      ['denied', 'failed', 'access_denied', 0],
      ['buggy', 'failed', 'invalid_details', 0],
    ]);
    expect(seen.sort()).toEqual(['buggy:failed', 'denied:failed', 'ok:succeeded']);
  });

  it('respects the concurrency limit', async () => {
    let active = 0;
    let peak = 0;
    const slow = collector('slow', async function* () {
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 10));
      active--;
      yield* [];
    });
    await runCollectors(
      Array.from({ length: 10 }, () => ({ collector: slow, ctx, region: 'r' })),
      3,
    );
    expect(peak).toBe(3);
  });
});

describe('ownerOf', () => {
  const ctx = {
    now: new Date(),
    settings: DEFAULT_SETTINGS,
    aws: {
      accountId: '1',
      region: 'r',
      credentials: { accessKeyId: 'a', secretAccessKey: 's' },
      ownerIndex: new Map([['arn:indexed', 'team-from-index']]),
    },
  };
  it('prefers inline tags in configured key order, then the tag index', () => {
    expect(
      ownerOf(ctx, 'arn:x', [
        { Key: 'team', Value: 'payments' },
        { Key: 'owner', Value: 'alice' },
      ]),
    ).toBe('alice');
    expect(ownerOf(ctx, 'arn:x', { team: 'payments' })).toBe('payments');
    expect(ownerOf(ctx, 'arn:indexed')).toBe('team-from-index');
    expect(ownerOf(ctx, 'arn:none')).toBeUndefined();
  });
});
