#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { DescribeRegionsCommand, EC2Client } from '@aws-sdk/client-ec2';
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  DEFAULT_SETTINGS,
  runCollectors,
  SEVERITIES,
  type CollectContext,
  type Collector,
  type CollectorRun,
  type ExternalTarget,
  type Severity,
} from '@expiry-radar/core';
import {
  awsCollectors,
  ownerIndex,
  rdapDomainCollector,
  tlsEndpointCollector,
} from '@expiry-radar/module-expiry';
import pkg from '../package.json' with { type: 'json' };
import { loadLifecycle } from './lifecycle.ts';
import { buildReport, exitCode, renderText } from './report.ts';

const HELP = `expiryradar ${pkg.version}: what expires in your AWS account, and when.

Usage:
  expiryradar [scan] [options]          every check in one AWS account
  expiryradar tls <host[:port]>...      TLS certificates (expiry, chain, hostname); no AWS needed
  expiryradar domain <name>...          domain registrations via RDAP; no AWS needed

  --profile <name>      AWS profile (default: the standard AWS credential chain)
  --regions <a,b>       only these regions (default: every enabled region)
  --days <N>            show what is due within N days (default 90)
  --fail-on <severity>  exit 1 if anything is at or above it: info, low, medium, high, critical (default low)
  --json                machine-readable output ("schema": 1)
  --quiet               no link to expiry-radar.com
  --offline             no request to expiry-radar.com: use the end-of-support data built into this release
  -h, --help            this help

Exit codes: 0 nothing found, 1 found at or above --fail-on, 2 a check or the run failed.
Read-only; the IAM actions it needs are listed when one is missing. The only request besides
your own checks fetches end-of-support data from expiry-radar.com (no findings, ids or regions).
https://expiry-radar.com`;

interface Scanned {
  runs: CollectorRun[];
  collectors: readonly Collector[];
  account: string | null;
  regions: string[];
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      profile: { type: 'string' },
      regions: { type: 'string' },
      days: { type: 'string', default: '90' },
      'fail-on': { type: 'string', default: 'low' },
      json: { type: 'boolean', default: false },
      quiet: { type: 'boolean', default: false },
      offline: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    console.log(HELP);
    return 0;
  }
  const days = Number(values.days);
  if (!Number.isInteger(days) || days < 0)
    throw new UsageError('--days must be a whole number of days');
  const failOn = values['fail-on'] as Severity;
  if (!SEVERITIES.includes(failOn))
    throw new UsageError(`--fail-on must be one of ${SEVERITIES.join(', ')}`);

  const [command = 'scan', ...args] = positionals;
  if (command !== 'scan' && command !== 'tls' && command !== 'domain')
    throw new UsageError(`unknown command: ${command}`);
  if (command === 'scan' && args.length)
    throw new UsageError(`unexpected arguments: ${args.join(' ')}`);
  const targets = command === 'scan' ? [] : parseTargets(command, args);

  const now = new Date();
  // Before any collector runs: they read end-of-support dates from it.
  const lifecycle = await loadLifecycle({ offline: values.offline, version: pkg.version });
  const scanned =
    command === 'scan'
      ? await scanAws(values.profile, values.regions, now)
      : await scanTargets(command, targets, now);

  const report = buildReport({ ...scanned, now, days, failOn, version: pkg.version, lifecycle });
  console.log(
    values.json ? JSON.stringify(report, null, 2) : renderText(report, { quiet: values.quiet }),
  );
  return exitCode(report);
}

async function scanAws(
  profile: string | undefined,
  regionList: string | undefined,
  now: Date,
): Promise<Scanned> {
  const only = regionList
    ?.split(',')
    .map((r) => r.trim())
    .filter(Boolean);
  // The profile's region, else us-east-1 (enabled in every account), only to discover regions.
  const home = await new EC2Client({ ...(profile ? { profile } : {}) }).config
    .region()
    .catch(() => 'us-east-1');
  const region = only?.[0] ?? home;
  const ec2 = new EC2Client({ region, maxAttempts: 3, ...(profile ? { profile } : {}) });
  // shortcut: credentials resolved once; temporary ones must outlive the scan (minutes).
  const credentials = await ec2.config.credentials();
  const who = await new STSClient({ region, credentials }).send(new GetCallerIdentityCommand({}));
  const accountId = who.Account ?? '';
  const enabled = await ec2.send(new DescribeRegionsCommand({})); // enabled/opted-in regions only
  const regions = (enabled.Regions ?? [])
    .flatMap((r) => (r.RegionName ? [r.RegionName] : []))
    .filter((r) => !only || only.includes(r))
    .sort();

  const base = { now, settings: DEFAULT_SETTINGS };
  // Regional checks in the chosen regions; global ones (IAM, Route 53 Domains, Savings Plans)
  // always, once, in their home region.
  const global = awsCollectors.filter((c) => !c.regional);
  const homes = new Set(global.map((c) => c.homeRegion ?? 'us-east-1'));
  const tasks: { collector: Collector; ctx: CollectContext; region: string }[] = [];
  for (const r of [...new Set([...regions, ...homes])]) {
    const aws = { accountId, region: r, credentials };
    // Owner tags are best effort, as in the product.
    const index = await ownerIndex(aws, DEFAULT_SETTINGS.ownerTagKeys).catch(() => undefined);
    const ctx = { ...base, aws: { ...aws, ownerIndex: index } };
    for (const collector of awsCollectors) {
      const runsHere = collector.regional
        ? regions.includes(r)
        : (collector.homeRegion ?? 'us-east-1') === r;
      if (runsHere) tasks.push({ collector, ctx, region: r });
    }
  }
  const runs = await runCollectors(tasks, 8);
  return { runs, collectors: awsCollectors, account: accountId, regions };
}

function parseTargets(kind: 'tls' | 'domain', args: string[]): ExternalTarget[] {
  if (!args.length) throw new UsageError(`${kind} needs at least one host`);
  return args.map((arg) => {
    if (kind === 'domain') return { kind, host: arg };
    let url: URL;
    try {
      url = new URL(`tls://${arg}`);
    } catch {
      throw new UsageError(`not a host[:port]: ${arg}`);
    }
    if (url.username || url.password || url.pathname || url.search || url.hash)
      throw new UsageError(`not a host[:port]: ${arg}`);
    const host = url.hostname.replace(/^\[(.*)\]$/, '$1'); // [::1] -> ::1
    return { kind, host, ...(url.port ? { port: Number(url.port) } : {}) };
  });
}

/** The product's TLS and RDAP collectors, with its SSRF rules and default allowed ports. */
async function scanTargets(
  kind: 'tls' | 'domain',
  targets: ExternalTarget[],
  now: Date,
): Promise<Scanned> {
  const collector = kind === 'tls' ? tlsEndpointCollector() : rdapDomainCollector();
  const ctx = { now, settings: DEFAULT_SETTINGS, targets };
  const runs = await runCollectors([{ collector, ctx, region: null }], 1);
  return { runs, collectors: [collector], account: null, regions: [] };
}

class UsageError extends Error {}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    const usage =
      err instanceof UsageError || (err as { code?: string }).code?.startsWith('ERR_PARSE_ARGS');
    console.error(
      `expiryradar: ${err instanceof Error ? err.message : String(err)}${usage ? '\nRun expiryradar --help.' : ''}`,
    );
    process.exitCode = 2;
  },
);
