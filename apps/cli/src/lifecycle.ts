import { datasetVersion, PublishedLifecycle, useRecords } from '@expiry-radar/lifecycle-data';
import { Check } from 'typebox/value';

export const LIFECYCLE_URL = 'https://expiry-radar.com/lifecycle.json';

export interface LifecycleInfo {
  datasetVersion: string;
  source: 'online' | 'built-in';
  latestCli: string | null;
}

/**
 * Fresh end-of-support dates from expiry-radar.com, else the copy built into this release.
 * The request carries only the User-Agent (ADR-057): no findings, account ids or regions.
 */
export async function loadLifecycle(opts: {
  offline: boolean;
  version: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}): Promise<LifecycleInfo> {
  const builtIn = { datasetVersion, source: 'built-in' as const, latestCli: null };
  if (opts.offline) return builtIn;
  try {
    const res = await (opts.fetch ?? fetch)(LIFECYCLE_URL, {
      headers: {
        'user-agent': `expiryradar/${opts.version} (${process.platform}-${process.arch})`,
      },
      signal: AbortSignal.timeout(opts.timeoutMs ?? 1000),
    });
    if (!res.ok) return builtIn;
    const file: unknown = await res.json();
    if (!Check(PublishedLifecycle, file)) return builtIn;
    useRecords(file.records);
    return { datasetVersion: file.datasetVersion, source: 'online', latestCli: file.latestCli };
  } catch {
    return builtIn; // offline, slow, blocked by a proxy: the built-in copy is good enough
  }
}

/** a > b for plain x.y.z versions. */
export function isNewer(a: string, b: string) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d > 0;
  }
  return false;
}
