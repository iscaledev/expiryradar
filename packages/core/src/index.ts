import { createHash } from 'node:crypto';
import type { AwsCredentialIdentity } from '@smithy/types';
import type { TSchema } from 'typebox';
import { Errors } from 'typebox/value';

export * from './net.ts';
export * from './plans.ts';

export type Provider = 'aws' | 'gcp' | 'azure' | 'gitlab' | 'kubernetes' | 'external';
export type FindingKind = 'expiry' | 'upgrade' | 'cost_anomaly' | 'drift' | 'ci';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface ResourceRef {
  provider: Provider;
  accountId?: string;
  region?: string;
  type: string; // e.g. "acm:certificate"
  id: string; // ARN or natural id
  name?: string;
}

/** What a collector emits; the findings engine (M6) turns drafts into findings. */
export interface FindingDraft {
  kind: FindingKind;
  collectorId: string;
  resourceRef: ResourceRef;
  dueAt: Date | null;
  /**
   * Changes when the resource is renewed, rotated or upgraded (cert NotAfter, key id, engine
   * major, ...). New generation => new fingerprint => old finding auto-resolves (ADR-013).
   */
  generation: string;
  /** Severity bumps: imported_cert, auto_renew_off, extended_support, ... */
  modifiers: string[];
  /** Only for findings without a dueAt (unreachable endpoint, unsupported TLD, ...). */
  severity?: Severity;
  owner?: string; // value of the first matching routing tag, nothing else is kept
  details: Record<string, unknown>;
}

export function fingerprint(d: Pick<FindingDraft, 'collectorId' | 'resourceRef' | 'generation'>) {
  const r = d.resourceRef;
  const parts = [d.collectorId, r.provider, r.accountId ?? '', r.region ?? '', r.type, r.id];
  return createHash('sha256')
    .update([...parts, d.generation].join('\u0000'))
    .digest('hex');
}

export interface TenantSettings {
  thresholdsDays: number[];
  accessKeyRotationDays: number;
  accessKeyUnusedDays: number;
  secretRotationDays: number;
  /** Tag keys checked in order to route a finding to an owner. */
  ownerTagKeys: string[];
  /** IANA zone for the weekly digest (Monday 08:00 local). */
  timezone: string;
  /** iCal feed shows collector labels instead of resource identifiers. */
  icalRedact: boolean;
}

export const DEFAULT_SETTINGS: TenantSettings = {
  thresholdsDays: [90, 30, 14, 7, 1],
  accessKeyRotationDays: 90,
  accessKeyUnusedDays: 90,
  secretRotationDays: 90,
  ownerTagKeys: ['owner', 'team'],
  timezone: 'Europe/Berlin',
  icalRedact: false,
};

export interface ExternalTarget {
  kind: 'tls' | 'domain';
  host: string;
  port?: number;
}

export interface CollectContext {
  now: Date;
  settings: TenantSettings;
  aws?: AwsContext;
  targets?: readonly ExternalTarget[];
}

/** First routing-tag value present, from inline tags or the region's tag index. */
export function ownerOf(
  ctx: CollectContext,
  arn: string | undefined,
  tags?: Record<string, string> | { Key?: string; Value?: string }[],
): string | undefined {
  const map = Array.isArray(tags)
    ? Object.fromEntries(tags.map((t) => [t.Key ?? '', t.Value ?? '']))
    : (tags ?? {});
  for (const k of ctx.settings.ownerTagKeys) if (map[k]) return map[k];
  return arn ? ctx.aws?.ownerIndex?.get(arn) : undefined;
}

export const DAY_MS = 86_400_000;
export const addDays = (d: Date, days: number) => new Date(d.getTime() + days * DAY_MS);

/** Where an AWS collector runs: the assumed customer role, one account, one region. */
export interface AwsContext {
  accountId: string;
  region: string;
  credentials: AwsCredentialIdentity;
  /** ARN -> owner tag value for this region (Resource Groups Tagging API), if fetched. */
  ownerIndex?: ReadonlyMap<string, string>;
}

export interface Collector {
  id: string; // e.g. "aws.acm.certificate"
  provider: Provider;
  /** true: run in every enabled region of the account; false: once, in `homeRegion`. */
  regional: boolean;
  homeRegion?: string;
  /** IAM actions this collector calls. Unioned into the customer CloudFormation template. */
  permissions: readonly string[];
  /** One cheap read call proving the permissions work (onboarding verification). */
  probe?: (ctx: AwsContext) => Promise<unknown>;
  /** Validates FindingDraft.details before anything is stored. */
  detailsSchema: TSchema;
  collect: (ctx: CollectContext) => AsyncIterable<FindingDraft>;
}

export interface InsightModule {
  id: string; // e.g. "expiry"
  version: string;
  collectors: readonly Collector[];
  defaultSchedule: string; // cron, evaluated by the scheduler
}

/** Sorted, de-duplicated IAM actions needed by the given modules for one provider. */
export function requiredPermissions(modules: readonly InsightModule[], provider: Provider) {
  const actions = modules.flatMap((m) =>
    m.collectors.filter((c) => c.provider === provider).flatMap((c) => c.permissions),
  );
  return [...new Set(actions)].sort();
}

export type AwsErrorKind = 'access_denied' | 'throttled' | 'not_available' | 'other';

/**
 * Collapse AWS SDK errors into what the product cares about. A collector failing with
 * access_denied degrades gracefully ("update your stack"); it never fails the whole scan.
 */
export function classifyAwsError(err: unknown): { kind: AwsErrorKind; code: string } {
  const e = (err ?? {}) as {
    name?: string;
    code?: string;
    $metadata?: { httpStatusCode?: number };
  };
  const code = e.name ?? e.code ?? 'Unknown';
  const status = e.$metadata?.httpStatusCode;
  if (/Throttl|TooManyRequests|RequestLimitExceeded|SlowDown/i.test(code) || status === 429) {
    return { kind: 'throttled', code };
  }
  if (/AccessDenied|UnauthorizedOperation|AuthorizationError|NotAuthorized/i.test(code)) {
    return { kind: 'access_denied', code };
  }
  // Disabled/opt-in regions and services absent from a region.
  if (/OptInRequired|UnrecognizedClient|InvalidClientTokenId|ENOTFOUND/i.test(code)) {
    return { kind: 'not_available', code };
  }
  if (status === 403) return { kind: 'access_denied', code };
  return { kind: 'other', code };
}

export interface CollectorRun {
  collectorId: string;
  region: string | null;
  status: 'succeeded' | 'failed';
  errorKind?: AwsErrorKind | 'invalid_details';
  errorCode?: string;
  durationMs: number;
  drafts: FindingDraft[];
}

/**
 * Runs collectors with bounded concurrency. A failing collector (AccessDenied, throttling,
 * a bug) yields a failed run and never fails the scan. Drafts of failed runs are dropped, so
 * nothing gets auto-resolved on partial data. `onRun` sees each run as it finishes.
 */
export async function runCollectors(
  tasks: readonly { collector: Collector; ctx: CollectContext; region: string | null }[],
  concurrency = 4,
  onRun?: (run: CollectorRun) => void,
): Promise<CollectorRun[]> {
  const results: CollectorRun[] = new Array<CollectorRun>(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const i = next++;
      const t = tasks[i];
      if (!t) break;
      const started = Date.now();
      const base = { collectorId: t.collector.id, region: t.region };
      let run: CollectorRun;
      try {
        const drafts: FindingDraft[] = [];
        for await (const d of t.collector.collect(t.ctx)) {
          const errors = Errors(t.collector.detailsSchema, d.details);
          if (errors.length) {
            throw Object.assign(new Error(JSON.stringify(errors.slice(0, 3))), {
              name: 'InvalidDetails',
            });
          }
          drafts.push(d);
        }
        run = { ...base, status: 'succeeded', durationMs: Date.now() - started, drafts };
      } catch (err) {
        const invalid = (err as { name?: string }).name === 'InvalidDetails';
        const c = classifyAwsError(err);
        run = {
          ...base,
          status: 'failed',
          errorKind: invalid ? 'invalid_details' : c.kind,
          errorCode: c.code,
          durationMs: Date.now() - started,
          drafts: [],
        };
      }
      results[i] = run;
      onRun?.(run);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, worker));
  return results;
}
export * from './severity.ts';
