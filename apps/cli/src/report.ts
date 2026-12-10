import { styleText } from 'node:util';
import {
  computeSeverity,
  daysLeft,
  SEVERITIES,
  type Collector,
  type CollectorRun,
  type Severity,
} from '@expiry-radar/core';
import { isNewer, type LifecycleInfo } from './lifecycle.ts';

/** What one run of the CLI found. `--json` prints it as is; `schema` is stable from 1.0 (ADR-057). */
export interface Report {
  schema: 1;
  version: string;
  generatedAt: string;
  account: string | null;
  regions: string[];
  days: number;
  failOn: Severity;
  findings: {
    severity: Severity;
    check: string;
    type: string;
    id: string;
    name: string | null;
    region: string | null;
    dueAt: string | null;
    daysLeft: number | null;
    owner: string | null;
    /** Why it matters beyond the date, e.g. chain_invalid, unreachable, blocked_destination. */
    modifiers: string[];
    details: Record<string, unknown>;
  }[];
  checks: {
    check: string;
    region: string | null;
    status: 'ok' | 'no_access' | 'error';
    error?: string;
  }[];
  missingPermissions: string[];
  /** End-of-support dates used: their date and where they came from. */
  lifecycle: { datasetVersion: string; source: 'online' | 'built-in' };
  /** Newest released CLI, when the online data says so. */
  latestCli: string | null;
}

const rank = (s: Severity) => SEVERITIES.indexOf(s);
const STALE_DAYS = 60;
/** Broken today whatever the date says, so --days never hides them. */
const BROKEN_NOW = new Set(['chain_invalid', 'hostname_mismatch']);

export function buildReport(input: {
  runs: readonly CollectorRun[];
  collectors: readonly Collector[];
  now: Date;
  days: number;
  failOn: Severity;
  version: string;
  account: string | null;
  regions: string[];
  lifecycle: LifecycleInfo;
}): Report {
  const { runs, now, days } = input;
  const findings = runs
    .flatMap((r) => r.drafts)
    .filter(
      (d) =>
        !d.dueAt || daysLeft(d.dueAt, now) <= days || d.modifiers.some((m) => BROKEN_NOW.has(m)),
    )
    .map((d) => ({
      severity: computeSeverity(d, now),
      check: d.collectorId,
      type: d.resourceRef.type,
      id: d.resourceRef.id,
      name: d.resourceRef.name ?? null,
      region: d.resourceRef.region ?? null,
      dueAt: d.dueAt?.toISOString() ?? null,
      daysLeft: d.dueAt ? daysLeft(d.dueAt, now) : null,
      owner: d.owner ?? null,
      modifiers: d.modifiers,
      details: d.details,
    }))
    .sort((a, b) => rank(b.severity) - rank(a.severity) || (a.daysLeft ?? 0) - (b.daysLeft ?? 0));
  const checks = runs.map(toCheck);
  const denied = new Set(checks.filter((c) => c.status === 'no_access').map((c) => c.check));
  const missingPermissions = [
    ...new Set(input.collectors.filter((c) => denied.has(c.id)).flatMap((c) => c.permissions)),
  ].sort();
  return {
    schema: 1,
    version: input.version,
    generatedAt: now.toISOString(),
    account: input.account,
    regions: input.regions,
    days,
    failOn: input.failOn,
    findings,
    checks,
    missingPermissions,
    lifecycle: { datasetVersion: input.lifecycle.datasetVersion, source: input.lifecycle.source },
    latestCli: input.lifecycle.latestCli,
  };
}

/** A run as the report shows it; a service absent from a region counts as ok. */
export function toCheck(r: CollectorRun): Report['checks'][number] {
  return {
    check: r.collectorId,
    region: r.region,
    status:
      r.status === 'succeeded' || r.errorKind === 'not_available'
        ? 'ok'
        : r.errorKind === 'access_denied'
          ? 'no_access'
          : 'error',
    ...(r.status === 'failed' && r.errorKind !== 'not_available' && r.errorKind !== 'access_denied'
      ? { error: r.errorCode ?? r.errorKind ?? 'error' }
      : {}),
  };
}

/** 1: something at or above --fail-on; 2: a check errored (a CI gate must not pass blind); 0: clean. */
export function exitCode(r: Report) {
  if (r.findings.some((f) => rank(f.severity) >= rank(r.failOn))) return 1;
  return r.checks.some((c) => c.status === 'error') ? 2 : 0;
}

type Style = Parameters<typeof styleText>[0];
const SEVERITY_STYLE: Record<Severity, Style> = {
  critical: ['bold', 'red'],
  high: 'red',
  medium: 'yellow',
  low: 'blue',
  info: 'gray',
};

const paint = (s: Style, t: string) => styleText(s, t);

/** One line per check: ✓, – no access in <regions>, or ✗ <errors>. Also the live progress. */
export function checkLines(checks: readonly Report['checks'][number][]) {
  const lines: string[] = [];
  const byCheck = new Map<string, { ok: number; noAccess: string[]; errors: string[] }>();
  for (const c of checks) {
    const e = byCheck.get(c.check) ?? { ok: 0, noAccess: [], errors: [] };
    if (c.status === 'ok') e.ok++;
    else if (c.status === 'no_access') e.noAccess.push(c.region ?? 'global');
    else e.errors.push(`${c.region ?? 'global'}: ${c.error ?? 'error'}`);
    byCheck.set(c.check, e);
  }
  for (const [check, e] of byCheck) {
    if (e.errors.length) lines.push(paint('red', `✗ ${check}  ${e.errors.join(', ')}`));
    else if (e.noAccess.length)
      lines.push(paint('gray', `– ${check}  no access in ${e.noAccess.join(', ')}`));
    else lines.push(paint('green', `✓ ${check}`));
  }
  return lines;
}

/** Human output. styleText drops colour by itself off a TTY and with NO_COLOR. */
export function renderText(r: Report, opts: { quiet: boolean }) {
  const lines: string[] = [];
  const where = r.account ? `AWS account ${r.account} · ${String(r.regions.length)} regions` : '';
  if (where) lines.push(paint('bold', `Expiry Radar · ${where}`), '');
  lines.push(...checkLines(r.checks), '');
  if (!r.findings.length)
    lines.push(paint('green', `✓ Nothing expires in the next ${String(r.days)} days.`));
  for (const f of r.findings) {
    const when =
      f.daysLeft === null
        ? ''
        : f.daysLeft < 0
          ? `${String(-f.daysLeft)}d overdue`
          : `in ${String(f.daysLeft)}d`;
    lines.push(
      [
        paint(SEVERITY_STYLE[f.severity], f.severity.toUpperCase().padEnd(8)),
        when.padEnd(12),
        (f.dueAt?.slice(0, 10) ?? '').padEnd(10),
        f.type,
        f.name ?? f.id,
        f.modifiers.join(', '),
        f.region ?? '',
        f.owner ? `owner: ${f.owner}` : '',
      ]
        .filter(Boolean)
        .join('  '),
    );
  }

  if (r.missingPermissions.length) {
    lines.push('', paint('gray', `Missing IAM actions: ${r.missingPermissions.join(', ')}`));
  }
  if (r.account) {
    // Only AWS checks use end-of-support dates.
    const { datasetVersion, source } = r.lifecycle;
    lines.push('', paint('gray', `End-of-support data: ${datasetVersion} (${source})`));
    const age = Math.floor((Date.parse(r.generatedAt) - Date.parse(datasetVersion)) / 86_400_000);
    if (source === 'built-in' && age > STALE_DAYS) {
      lines.push(
        paint('yellow', `It is ${String(age)} days old: run online or update expiryradar.`),
      );
    }
  }
  if (r.latestCli && isNewer(r.latestCli, r.version)) {
    lines.push('', paint('yellow', `expiryradar ${r.latestCli} is out (you have ${r.version}).`));
  }
  if (!opts.quiet) {
    lines.push(
      '',
      'Get alerts before these expire, every day, in Slack or email → https://expiry-radar.com/?utm_source=cli',
    );
  }
  return lines.join('\n');
}
