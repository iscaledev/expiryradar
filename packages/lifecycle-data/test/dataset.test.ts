import { describe, expect, it } from 'vitest';
import { LifecycleFile, lifecycle, records, toDate } from '../src/index.ts';

describe('lifecycle dataset', () => {
  it('publishes its JSON Schema (reviewed snapshot)', async () => {
    await expect(`${JSON.stringify(LifecycleFile, null, 2)}\n`).toMatchFileSnapshot(
      '../schema.json',
    );
  });

  it('has unique product/cycle keys, real dates and consistent ordering', () => {
    const keys = records.map((r) => `${r.product}|${r.cycle}`);
    expect(new Set(keys).size).toBe(keys.length);
    for (const r of records) {
      for (const d of [r.standardSupportEnd, r.extendedSupportEnd, r.blockCreate, r.blockUpdate]) {
        if (d) expect(toDate(d)?.toISOString().slice(0, 10), `${r.product} ${r.cycle}`).toBe(d);
      }
      if (r.standardSupportEnd && r.extendedSupportEnd) {
        expect(r.extendedSupportEnd > r.standardSupportEnd, `${r.product} ${r.cycle}`).toBe(true);
      }
    }
  });

  it('looks up by product and cycle', () => {
    expect(lifecycle('eks', '1.33')).toMatchObject({
      standardSupportEnd: '2026-07-29',
      extendedSupportEnd: '2027-07-29',
    });
    expect(lifecycle('lambda', 'nodejs20.x')?.standardSupportEnd).toBe('2026-04-30');
    expect(lifecycle('mysql', '8.0')?.standardSupportEnd).toBe('2026-07-31');
    expect(lifecycle('lambda', 'cobol1.x')).toBeUndefined();
  });
});
