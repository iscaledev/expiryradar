import { Type, type Static } from 'typebox';
import { Errors } from 'typebox/value';
import eksData from '../data/eks.json' with { type: 'json' };
import elasticacheData from '../data/elasticache.json' with { type: 'json' };
import lambdaData from '../data/lambda.json' with { type: 'json' };
import rdsData from '../data/rds.json' with { type: 'json' };

const IsoDate = Type.String({ pattern: '^\\d{4}-\\d{2}-\\d{2}$' });

/**
 * One product lifecycle cycle. Live AWS APIs win (EKS DescribeClusterVersions, RDS
 * DescribeDBMajorEngineVersions); this dataset is the fallback and the only source for Lambda
 * and ElastiCache (no lifecycle API).
 * For Lambda, `standardSupportEnd` is the runtime deprecation date.
 */
export const LifecycleRecord = Type.Object(
  {
    // 'eks' | 'lambda' | 'elasticache-redis' | RDS engine name ('postgres', 'aurora-mysql', ...)
    product: Type.String(),
    cycle: Type.String(), // '1.33' | '16' | '8.0' | 'nodejs22.x'
    standardSupportEnd: Type.Optional(IsoDate),
    extendedSupportEnd: Type.Optional(IsoDate),
    blockCreate: Type.Optional(IsoDate),
    blockUpdate: Type.Optional(IsoDate),
    sourceUrl: Type.String({ pattern: '^https://' }),
    verifiedAt: IsoDate,
  },
  { additionalProperties: false },
);
export type LifecycleRecord = Static<typeof LifecycleRecord>;

export const LifecycleFile = Type.Object(
  { datasetVersion: IsoDate, records: Type.Array(LifecycleRecord) },
  { additionalProperties: false },
);

const files = { eks: eksData, rds: rdsData, lambda: lambdaData, elasticache: elasticacheData };
for (const [name, file] of Object.entries(files)) {
  const errors = Errors(LifecycleFile, file);
  if (errors.length)
    throw new Error(`lifecycle-data/${name}.json invalid: ${JSON.stringify(errors)}`);
}

export const records: readonly LifecycleRecord[] = Object.values(files).flatMap(
  (f) => f.records as LifecycleRecord[],
);

/** The newest file's date: the public calendar's "Last updated". */
export const datasetVersion = Object.values(files)
  .map((f) => f.datasetVersion)
  .sort()
  .at(-1) as string;

/** https://expiry-radar.com/lifecycle.json, written by the web build for the CLI (ADR-057). */
export const PublishedLifecycle = Type.Object({
  datasetVersion: IsoDate,
  records: Type.Array(LifecycleRecord),
  latestCli: Type.String(),
});
export type PublishedLifecycle = Static<typeof PublishedLifecycle>;

const keyed = (rs: readonly LifecycleRecord[]) =>
  new Map(rs.map((r) => [`${r.product}|${r.cycle}`, r]));
let index = keyed(records);

/** The CLI swaps in a fresher published copy; the product never calls this. */
export function useRecords(next: readonly LifecycleRecord[]) {
  index = keyed(next);
}

export function lifecycle(product: string, cycle: string): LifecycleRecord | undefined {
  return index.get(`${product}|${cycle}`);
}

export const toDate = (iso: string | undefined) => (iso ? new Date(`${iso}T00:00:00Z`) : undefined);
