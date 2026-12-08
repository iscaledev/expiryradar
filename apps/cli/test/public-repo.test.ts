import { existsSync, readFileSync } from 'node:fs';
import { awsCollectors } from '@expiry-radar/module-expiry';
import { expect, it } from 'vitest';

// apps/cli/public-repo/README.md here; the repository's README.md in iscaledev/expiryradar.
const readme = ['../public-repo/README.md', '../../../README.md']
  .map((p) => new URL(p, import.meta.url))
  .find((u) => existsSync(u));

it('the README policy allows exactly what the CLI calls', () => {
  if (!readme) throw new Error('README.md not found');
  const json = /## IAM policy[\s\S]*?```json\n([\s\S]*?)```/.exec(
    readFileSync(readme, 'utf8'),
  )?.[1];
  const policy = JSON.parse(json ?? '{}') as {
    Statement: { Sid: string; Action: string[] }[];
  };
  const allowed = policy.Statement.find((s) => s.Sid === 'ReadMetadata')?.Action;
  // Region discovery and owner tags (main.ts, ownerIndex), as in the product's reader role.
  const needed = [
    ...new Set([
      ...awsCollectors.flatMap((c) => c.permissions),
      'ec2:DescribeRegions',
      'tag:GetResources',
    ]),
  ].sort();
  expect(allowed).toEqual(needed);
});
