import { DEFAULT_SETTINGS, type Severity, type TenantSettings } from './index.ts';

export const SEVERITIES: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

/** Each one raises the level by one step (approved M6 defaults). */
const RAISE = new Set([
  'imported_cert', // never auto-renews
  'renewal_ineligible',
  'auto_renew_off',
  'rotation_disabled',
  'unused',
  'extended_support', // paying for extended support already
  'chain_invalid',
  'hostname_mismatch',
  'updates_blocked',
]);
/** Each one lowers the level by one step: expiry of an unused certificate breaks nothing. */
const LOWER = new Set(['not_in_use']);

const DAY = 86_400_000;

/** Whole days until due, rounded up; negative when overdue. */
export const daysLeft = (dueAt: Date, now: Date) =>
  Math.ceil((dueAt.getTime() - now.getTime()) / DAY);

export function computeSeverity(
  f: { dueAt: Date | null; modifiers: readonly string[]; severity?: Severity | null },
  now: Date,
): Severity {
  if (!f.dueAt) return f.severity ?? 'info'; // collector-defined (unreachable, unsupported, ...)
  const days = daysLeft(f.dueAt, now);
  let level = days <= 7 ? 4 : days <= 14 ? 3 : days <= 30 ? 2 : days <= 90 ? 1 : 0;
  for (const m of f.modifiers) {
    if (RAISE.has(m)) level++;
    if (LOWER.has(m)) level--;
  }
  return SEVERITIES[Math.max(0, Math.min(4, level))] ?? 'info';
}

/**
 * The tightest notification threshold already crossed (e.g. 5 days left with [90,30,14,7,1]
 * -> 7), or null if none yet. Overdue findings sit at the smallest threshold.
 */
export function crossedThreshold(
  dueAt: Date | null,
  now: Date,
  thresholds: readonly number[],
): number | null {
  if (!dueAt) return null;
  const days = daysLeft(dueAt, now);
  const crossed = thresholds.filter((t) => days <= t);
  return crossed.length ? Math.min(...crossed) : null;
}

const isTimeZone = (v: unknown): v is string =>
  typeof v === 'string' && Intl.supportedValuesOf('timeZone').includes(v);

/** tenants.settings is user-editable JSON: take only well-typed values, default the rest. */
export function mergeSettings(raw: unknown): TenantSettings {
  const s = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const days = (v: unknown, d: number) =>
    typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 3650 ? v : d;
  const thresholds = Array.isArray(s.thresholdsDays)
    ? s.thresholdsDays.filter((t): t is number => typeof t === 'number' && t >= 0 && t <= 3650)
    : [];
  const keys = Array.isArray(s.ownerTagKeys)
    ? s.ownerTagKeys.filter(
        (k): k is string => typeof k === 'string' && k.length > 0 && k.length <= 128,
      )
    : [];
  return {
    thresholdsDays: thresholds.length
      ? [...new Set(thresholds)].sort((a, b) => b - a)
      : DEFAULT_SETTINGS.thresholdsDays,
    accessKeyRotationDays: days(s.accessKeyRotationDays, DEFAULT_SETTINGS.accessKeyRotationDays),
    accessKeyUnusedDays: days(s.accessKeyUnusedDays, DEFAULT_SETTINGS.accessKeyUnusedDays),
    secretRotationDays: days(s.secretRotationDays, DEFAULT_SETTINGS.secretRotationDays),
    ownerTagKeys: keys.length ? keys.slice(0, 5) : DEFAULT_SETTINGS.ownerTagKeys,
    timezone: isTimeZone(s.timezone) ? s.timezone : DEFAULT_SETTINGS.timezone,
    icalRedact: typeof s.icalRedact === 'boolean' ? s.icalRedact : DEFAULT_SETTINGS.icalRedact,
  };
}
