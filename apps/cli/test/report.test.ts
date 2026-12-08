import type { Collector, CollectorRun, FindingDraft } from '@expiry-radar/core';
import { describe, expect, it } from 'vitest';
import type { LifecycleInfo } from '../src/lifecycle.ts';
import { buildReport, exitCode, renderText } from '../src/report.ts';

const now = new Date('2026-12-01T00:00:00Z');
const inDays = (n: number) => new Date(now.getTime() + n * 86_400_000);

const draft = (id: string, dueAt: Date | null, modifiers: string[] = []): FindingDraft => ({
  kind: 'expiry',
  collectorId: 'aws.acm.certificate',
  resourceRef: {
    provider: 'aws',
    accountId: '111111111111',
    region: 'eu-west-1',
    type: 'acm:certificate',
    id,
    name: `${id}.example.com`,
  },
  dueAt,
  generation: 'g1',
  modifiers,
  details: {},
});

const run = (r: Partial<CollectorRun>): CollectorRun => ({
  collectorId: 'aws.acm.certificate',
  region: 'eu-west-1',
  status: 'succeeded',
  durationMs: 1,
  drafts: [],
  ...r,
});

const collectors = [
  { id: 'aws.acm.certificate', permissions: ['acm:ListCertificates'] },
  { id: 'aws.route53domains.domain', permissions: ['route53domains:ListDomains'] },
] as unknown as Collector[];

const online: LifecycleInfo = { datasetVersion: '2026-11-20', source: 'online', latestCli: null };

const report = (
  runs: CollectorRun[],
  failOn: 'low' | 'high' = 'low',
  days = 90,
  lifecycle = online,
) =>
  buildReport({
    runs,
    collectors,
    now,
    days,
    failOn,
    version: '0.1.0',
    account: '111111111111',
    regions: ['eu-west-1'],
    lifecycle,
  });

describe('report', () => {
  it('keeps what is due within --days, most severe first', () => {
    const r = report([
      run({
        drafts: [draft('later', inDays(200)), draft('soon', inDays(5)), draft('month', inDays(25))],
      }),
    ]);
    expect(r).toMatchObject({ schema: 1, account: '111111111111', days: 90, failOn: 'low' });
    expect(r.findings.map((f) => [f.id, f.severity, f.daysLeft])).toEqual([
      ['soon', 'critical', 5],
      ['month', 'medium', 25],
    ]);
    expect(r.findings[0]).toMatchObject({
      type: 'acm:certificate',
      name: 'soon.example.com',
      region: 'eu-west-1',
      dueAt: inDays(5).toISOString(),
    });
  });

  it('keeps a certificate that is broken today even when it expires after --days', () => {
    const r = report([run({ drafts: [draft('selfsigned', inDays(700), ['chain_invalid'])] })]);
    expect(r.findings.map((f) => [f.id, f.modifiers])).toEqual([['selfsigned', ['chain_invalid']]]);
  });

  it('exits 1 at or above --fail-on, 0 below it', () => {
    const runs = [run({ drafts: [draft('month', inDays(25))] })]; // medium
    expect(exitCode(report(runs, 'low'))).toBe(1);
    expect(exitCode(report(runs, 'high'))).toBe(0);
    expect(exitCode(report([run({})]))).toBe(0);
  });

  it('lists the IAM actions of checks without access; that alone does not fail the run', () => {
    const r = report([
      run({}),
      run({
        collectorId: 'aws.route53domains.domain',
        region: 'us-east-1',
        status: 'failed',
        errorKind: 'access_denied',
        errorCode: 'AccessDeniedException',
      }),
      run({
        region: 'ap-east-1',
        status: 'failed',
        errorKind: 'not_available',
        errorCode: 'UnrecognizedClientException',
      }),
    ]);
    expect(r.checks.map((c) => c.status)).toEqual(['ok', 'no_access', 'ok']);
    expect(r.missingPermissions).toEqual(['route53domains:ListDomains']);
    expect(exitCode(r)).toBe(0);
  });

  it('exits 2 when a check errored and nothing else failed the gate', () => {
    const r = report([
      run({ status: 'failed', errorKind: 'throttled', errorCode: 'ThrottlingException' }),
    ]);
    expect(r.checks).toEqual([
      {
        check: 'aws.acm.certificate',
        region: 'eu-west-1',
        status: 'error',
        error: 'ThrottlingException',
      },
    ]);
    expect(exitCode(r)).toBe(2);
  });

  it('prints passed checks, findings and the product link unless --quiet', () => {
    const r = report([run({ drafts: [draft('soon', inDays(5))] })]);
    const text = renderText(r, { quiet: false });
    expect(text).toContain('✓ aws.acm.certificate');
    expect(text).toMatch(
      /CRITICAL\s+in 5d\s+2026-12-06\s+acm:certificate\s+soon\.example\.com\s+eu-west-1/,
    );
    expect(text).toContain('utm_source=cli');
    expect(renderText(r, { quiet: true })).not.toContain('expiry-radar.com');
    expect(renderText(report([run({})]), { quiet: true })).toContain(
      'Nothing expires in the next 90 days',
    );
  });

  it('shows the data date, warns when the built-in copy is stale, and names a newer CLI', () => {
    const text = (l: LifecycleInfo) => renderText(report([run({})], 'low', 90, l), { quiet: true });
    expect(text(online)).toContain('End-of-support data: 2026-11-20 (online)');
    expect(text(online)).not.toMatch(/days old|is out/);
    const stale = { datasetVersion: '2026-09-01', source: 'built-in', latestCli: null } as const;
    expect(text(stale)).toContain('It is 91 days old');
    expect(text({ ...online, latestCli: '0.2.0' })).toContain(
      'expiryradar 0.2.0 is out (you have 0.1.0).',
    );
    expect(text({ ...online, latestCli: '0.1.0' })).not.toContain('is out');
    expect(report([run({})]).lifecycle).toEqual({ datasetVersion: '2026-11-20', source: 'online' });
  });
});
