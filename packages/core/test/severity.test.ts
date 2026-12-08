import { describe, expect, it } from 'vitest';
import { DEFAULT_SETTINGS } from '../src/index.ts';
import { computeSeverity, crossedThreshold, daysLeft, mergeSettings } from '../src/severity.ts';

const NOW = new Date('2026-10-16T12:00:00Z');
const inDays = (n: number) => new Date(NOW.getTime() + n * 86_400_000);

describe('computeSeverity', () => {
  it.each([
    [-3, 'critical'],
    [0, 'critical'],
    [7, 'critical'],
    [8, 'high'],
    [14, 'high'],
    [15, 'medium'],
    [30, 'medium'],
    [31, 'low'],
    [90, 'low'],
    [91, 'info'],
  ] as const)('%d days left -> %s', (days, expected) => {
    expect(computeSeverity({ dueAt: inDays(days), modifiers: [] }, NOW)).toBe(expected);
  });

  it('modifiers raise/lower one step each, capped at both ends', () => {
    expect(computeSeverity({ dueAt: inDays(60), modifiers: ['imported_cert'] }, NOW)).toBe(
      'medium',
    );
    expect(
      computeSeverity({ dueAt: inDays(60), modifiers: ['imported_cert', 'auto_renew_off'] }, NOW),
    ).toBe('high');
    expect(computeSeverity({ dueAt: inDays(3), modifiers: ['imported_cert'] }, NOW)).toBe(
      'critical',
    );
    expect(computeSeverity({ dueAt: inDays(20), modifiers: ['not_in_use'] }, NOW)).toBe('low');
    expect(computeSeverity({ dueAt: inDays(200), modifiers: ['not_in_use'] }, NOW)).toBe('info');
    expect(computeSeverity({ dueAt: inDays(200), modifiers: ['something_new'] }, NOW)).toBe('info');
  });

  it('findings without a due date use the collector severity', () => {
    expect(
      computeSeverity({ dueAt: null, modifiers: ['unreachable'], severity: 'medium' }, NOW),
    ).toBe('medium');
    expect(computeSeverity({ dueAt: null, modifiers: [] }, NOW)).toBe('info');
  });
});

describe('crossedThreshold', () => {
  const t = DEFAULT_SETTINGS.thresholdsDays;
  it.each([
    [120, null],
    [90, 90],
    [45, 90],
    [30, 30],
    [5, 7],
    [1, 1],
    [-10, 1],
  ] as const)('%d days left -> %s', (days, expected) => {
    expect(crossedThreshold(inDays(days), NOW, t)).toBe(expected);
  });
  it('no due date, no threshold', () => {
    expect(crossedThreshold(null, NOW, t)).toBeNull();
  });
  it('daysLeft rounds partial days up', () => {
    expect(daysLeft(new Date(NOW.getTime() + 3_600_000), NOW)).toBe(1);
  });
});

describe('mergeSettings', () => {
  it('keeps valid values, drops junk, sorts and de-duplicates thresholds', () => {
    expect(
      mergeSettings({
        thresholdsDays: [7, 60, 7, 'x', -1],
        accessKeyRotationDays: 30,
        secretRotationDays: 0,
        ownerTagKeys: ['squad', 42],
        timezone: 'Mars/Olympus',
        icalRedact: true,
        unknown: true,
      }),
    ).toEqual({
      ...DEFAULT_SETTINGS,
      thresholdsDays: [60, 7],
      accessKeyRotationDays: 30,
      ownerTagKeys: ['squad'],
      icalRedact: true,
    });
    expect(mergeSettings({ timezone: 'America/New_York' }).timezone).toBe('America/New_York');
    expect(mergeSettings(null)).toEqual(DEFAULT_SETTINGS);
  });
});
