import { ACMClient, ListCertificatesCommand } from '@aws-sdk/client-acm';
import { DynamoDBClient, ListGlobalTablesCommand } from '@aws-sdk/client-dynamodb';
import { DescribeReservedInstancesCommand, EC2Client } from '@aws-sdk/client-ec2';
import {
  DescribeClusterCommand,
  DescribeClusterVersionsCommand,
  EKSClient,
  ListClustersCommand,
} from '@aws-sdk/client-eks';
import {
  DescribeCacheClustersCommand,
  DescribeReservedCacheNodesCommand,
  DescribeUpdateActionsCommand,
  ElastiCacheClient,
  type ServiceUpdateType,
} from '@aws-sdk/client-elasticache';
import {
  GetAccessKeyLastUsedCommand,
  IAMClient,
  ListAccessKeysCommand,
  ListUsersCommand,
} from '@aws-sdk/client-iam';
import { LambdaClient, ListFunctionsCommand, type Runtime } from '@aws-sdk/client-lambda';
import {
  DescribeReservedInstancesCommand as DescribeOsReservedCommand,
  OpenSearchClient,
} from '@aws-sdk/client-opensearch';
import {
  DescribeDBClustersCommand,
  DescribeDBInstancesCommand,
  DescribeDBMajorEngineVersionsCommand,
  DescribePendingMaintenanceActionsCommand,
  DescribeReservedDBInstancesCommand,
  RDSClient,
} from '@aws-sdk/client-rds';
import {
  GetResourcesCommand,
  ResourceGroupsTaggingAPIClient,
} from '@aws-sdk/client-resource-groups-tagging-api';
import { ListDomainsCommand, Route53DomainsClient } from '@aws-sdk/client-route-53-domains';
import { DescribeSavingsPlansCommand, SavingsplansClient } from '@aws-sdk/client-savingsplans';
import { ListSecretsCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import {
  DEFAULT_SETTINGS,
  fingerprint,
  runCollectors,
  type CollectContext,
  type Collector,
  type FindingDraft,
} from '@expiry-radar/core';
import { mockClient } from 'aws-sdk-client-mock';
import { afterEach, describe, expect, it } from 'vitest';
import {
  acmCertificate,
  dynamoDbLegacyGlobalTables,
  eksVersionSupport,
  elastiCacheEngineSupport,
  elastiCacheServiceUpdates,
  iamAccessKeyAge,
  lambdaRuntime,
  majorVersion,
  rdsEngineSupport,
  rdsPendingMaintenance,
  reservedEc2,
  reservedElastiCache,
  reservedOpenSearch,
  reservedRds,
  route53Domain,
  savingsPlans,
  secretsRotation,
} from '../src/aws.ts';
import { ownerIndex } from '../src/tags.ts';

const NOW = new Date('2026-10-16T00:00:00Z');
const ACCOUNT = '111111111111';
const d = (iso: string) => new Date(`${iso}T00:00:00Z`);

const ctx = (region = 'eu-north-1', index?: Map<string, string>): CollectContext => ({
  now: NOW,
  settings: DEFAULT_SETTINGS,
  aws: {
    accountId: ACCOUNT,
    region,
    credentials: { accessKeyId: 'ASIAEXAMPLE', secretAccessKey: 's', sessionToken: 't' },
    ownerIndex: index,
  },
});

/** Runs through runCollectors so details are schema-validated exactly like production. */
async function collect(c: Collector, context = ctx()): Promise<FindingDraft[]> {
  const [run] = await runCollectors([
    { collector: c, ctx: context, region: context.aws?.region ?? null },
  ]);
  if (run?.status !== 'succeeded')
    throw new Error(`${c.id} failed: ${String(run?.errorKind)} ${String(run?.errorCode)}`);
  return run.drafts;
}

const mocks: { reset: () => void }[] = [];
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters -- keeps the typed stub
const mock = <T extends Parameters<typeof mockClient>[0]>(c: T) => {
  const m = mockClient(c);
  mocks.push(m);
  return m;
};
// One mock per client class for the whole file: re-mocking a class would shadow earlier stubs.
const acm = mock(ACMClient);
const r53 = mock(Route53DomainsClient);
const iam = mock(IAMClient);
const sm = mock(SecretsManagerClient);
const sp = mock(SavingsplansClient);
const ec2 = mock(EC2Client);
const rds = mock(RDSClient);
const ec = mock(ElastiCacheClient);
const os = mock(OpenSearchClient);
const eks = mock(EKSClient);
const lambda = mock(LambdaClient);
const tagging = mock(ResourceGroupsTaggingAPIClient);
const ddb = mock(DynamoDBClient);
afterEach(() => {
  for (const m of mocks) m.reset();
});

describe('aws.acm.certificate', () => {
  const page1 = {
    CertificateSummaryList: [
      {
        CertificateArn: 'arn:cert/1',
        DomainName: 'a.example',
        NotAfter: d('2026-11-01'),
        Type: 'AMAZON_ISSUED' as const,
        Status: 'ISSUED' as const,
        InUse: true,
        RenewalEligibility: 'ELIGIBLE' as const,
      },
      {
        CertificateArn: 'arn:cert/2',
        DomainName: 'b.example',
        NotAfter: d('2026-12-01'),
        Type: 'IMPORTED' as const,
        Status: 'ISSUED' as const,
        InUse: false,
      },
    ],
    NextToken: 'p2',
  };
  const page2 = {
    CertificateSummaryList: [
      {
        CertificateArn: 'arn:cert/3',
        DomainName: 'c.example',
        NotAfter: d('2027-01-01'),
        Type: 'AMAZON_ISSUED' as const,
        Status: 'ISSUED' as const,
        InUse: true,
        RenewalEligibility: 'INELIGIBLE' as const,
      },
      { CertificateArn: 'arn:cert/4', NotAfter: d('2027-01-01'), Status: 'REVOKED' as const },
      { CertificateArn: 'arn:cert/5', Status: 'PENDING_VALIDATION' as const },
    ],
  };
  const setup = () => {
    acm
      .on(ListCertificatesCommand)
      .resolves(page1)
      .on(ListCertificatesCommand, { NextToken: 'p2' })
      .resolves(page2);
  };

  it('pages through all certificates of every key type and sets modifiers', async () => {
    setup();
    const drafts = await collect(
      acmCertificate,
      ctx('eu-north-1', new Map([['arn:cert/1', 'team-web']])),
    );
    expect(
      acm.commandCalls(ListCertificatesCommand)[0]?.args[0].input.Includes?.keyTypes,
    ).toContain('EC_prime256v1');
    expect(
      drafts.map((x) => [
        x.resourceRef.id,
        x.dueAt?.toISOString().slice(0, 10),
        x.modifiers,
        x.owner,
      ]),
    ).toEqual([
      ['arn:cert/1', '2026-11-01', [], 'team-web'],
      ['arn:cert/2', '2026-12-01', ['imported_cert', 'not_in_use'], undefined],
      ['arn:cert/3', '2027-01-01', ['renewal_ineligible'], undefined],
    ]);
    expect(drafts[0]?.resourceRef).toEqual({
      provider: 'aws',
      accountId: ACCOUNT,
      region: 'eu-north-1',
      type: 'acm:certificate',
      id: 'arn:cert/1',
      name: 'a.example',
    });
  });

  it('fingerprints are stable across rescans and change on renewal', async () => {
    setup();
    const first = (await collect(acmCertificate)).map(fingerprint);
    const second = (await collect(acmCertificate)).map(fingerprint);
    expect(second).toEqual(first);
    acm.reset();
    acm.on(ListCertificatesCommand).resolves({
      CertificateSummaryList: [{ ...page1.CertificateSummaryList[0], NotAfter: d('2027-11-01') }],
    });
    const renewed = (await collect(acmCertificate)).map(fingerprint);
    expect(renewed[0]).not.toBe(first[0]);
  });

  it('fans out per region; AccessDenied in one region fails only that run', async () => {
    acm.on(ListCertificatesCommand).callsFake(async (_input, getClient) => {
      const region = await (getClient() as ACMClient).config.region();
      if (region === 'ap-south-1')
        throw Object.assign(new Error('denied by SCP'), { name: 'AccessDeniedException' });
      return {
        CertificateSummaryList: [
          {
            CertificateArn: `arn:${region}`,
            NotAfter: d('2027-01-01'),
            Status: 'ISSUED',
            InUse: true,
          },
        ],
      };
    });
    const runs = await runCollectors(
      ['eu-north-1', 'us-east-1', 'ap-south-1'].map((r) => ({
        collector: acmCertificate,
        ctx: ctx(r),
        region: r,
      })),
    );
    expect(runs.map((r) => [r.region, r.status, r.drafts[0]?.resourceRef.region])).toEqual([
      ['eu-north-1', 'succeeded', 'eu-north-1'],
      ['us-east-1', 'succeeded', 'us-east-1'],
      ['ap-south-1', 'failed', undefined],
    ]);
    expect(runs[2]?.errorKind).toBe('access_denied');
  });
});

describe('aws.route53domains.domain', () => {
  it('flags auto-renew off; domains are global (no region)', async () => {
    r53.on(ListDomainsCommand).resolves({
      Domains: [
        { DomainName: 'a.example', Expiry: d('2027-02-01'), AutoRenew: true },
        { DomainName: 'b.example', Expiry: d('2026-11-20'), AutoRenew: false },
      ],
    });
    const drafts = await collect(route53Domain, ctx('us-east-1'));
    expect(drafts.map((x) => [x.resourceRef.id, x.modifiers])).toEqual([
      ['a.example', []],
      ['b.example', ['auto_renew_off']],
    ]);
    expect(drafts[0]?.resourceRef.region).toBeUndefined();
  });
});

describe('aws.iam.access_key_age', () => {
  it('virtual expiry = created + 90d, skips inactive keys, flags unused keys', async () => {
    iam
      .on(ListUsersCommand)
      .resolves({
        Users: [
          {
            UserName: 'ci',
            Arn: 'arn:user/ci',
            UserId: 'u',
            Path: '/',
            CreateDate: d('2024-01-01'),
          },
        ],
        Marker: 'm',
        IsTruncated: true,
      })
      .on(ListUsersCommand, { Marker: 'm' })
      .resolves({
        Users: [
          {
            UserName: 'bob',
            Arn: 'arn:user/bob',
            UserId: 'b',
            Path: '/',
            CreateDate: d('2024-01-01'),
          },
        ],
      });
    iam.on(ListAccessKeysCommand, { UserName: 'ci' }).resolves({
      AccessKeyMetadata: [
        { AccessKeyId: 'AKIAOLD', Status: 'Active', CreateDate: d('2026-01-01') },
        { AccessKeyId: 'AKIAOFF', Status: 'Inactive', CreateDate: d('2025-01-01') },
      ],
    });
    iam.on(ListAccessKeysCommand, { UserName: 'bob' }).resolves({
      AccessKeyMetadata: [
        { AccessKeyId: 'AKIANEW', Status: 'Active', CreateDate: d('2026-10-01') },
      ],
    });
    iam.on(GetAccessKeyLastUsedCommand, { AccessKeyId: 'AKIAOLD' }).resolves({
      AccessKeyLastUsed: {
        LastUsedDate: d('2026-03-01'),
        ServiceName: 's3',
        Region: 'eu-north-1',
      },
    });
    iam
      .on(GetAccessKeyLastUsedCommand, { AccessKeyId: 'AKIANEW' })
      .resolves({ AccessKeyLastUsed: { ServiceName: 'N/A', Region: 'N/A' } });

    const drafts = await collect(iamAccessKeyAge, ctx('us-east-1'));
    expect(
      drafts.map((x) => [
        x.resourceRef.id,
        x.dueAt?.toISOString().slice(0, 10),
        x.modifiers,
        x.generation,
      ]),
    ).toEqual([
      ['AKIAOLD', '2026-04-01', ['unused'], 'AKIAOLD'],
      ['AKIANEW', '2026-12-30', [], 'AKIANEW'],
    ]);
  });
});

describe('aws.secretsmanager.rotation', () => {
  it('uses NextRotationDate, flags disabled rotation, and only ever lists metadata', async () => {
    sm.on(ListSecretsCommand).resolves({
      SecretList: [
        {
          ARN: 'arn:secret/rot',
          Name: 'rot',
          RotationEnabled: true,
          LastRotatedDate: d('2026-09-01'),
          NextRotationDate: d('2026-10-31'),
        },
        {
          ARN: 'arn:secret/static',
          Name: 'static',
          RotationEnabled: false,
          CreatedDate: d('2025-01-01'),
          LastChangedDate: d('2026-06-01'),
          Tags: [{ Key: 'team', Value: 'payments' }],
        },
      ],
    });
    const drafts = await collect(secretsRotation);
    expect(
      drafts.map((x) => [
        x.resourceRef.name,
        x.dueAt?.toISOString().slice(0, 10),
        x.modifiers,
        x.owner,
      ]),
    ).toEqual([
      ['rot', '2026-10-31', [], undefined],
      ['static', '2026-08-30', ['rotation_disabled'], 'payments'],
    ]);
    expect(sm.calls().every((c) => c.args[0] instanceof ListSecretsCommand)).toBe(true);
    expect(sm.commandCalls(ListSecretsCommand)[0]?.args[0].input).toEqual({
      IncludePlannedDeletion: false,
    });
  });
});

describe('aws.savingsplans.commitment', () => {
  it('follows nextToken and keeps the hourly commitment', async () => {
    sp.on(DescribeSavingsPlansCommand)
      .resolves({
        savingsPlans: [
          {
            savingsPlanId: 'sp-1',
            savingsPlanArn: 'arn:sp/1',
            end: '2027-03-01T00:00:00Z',
            start: '2024-03-01T00:00:00Z',
            commitment: '1.25',
            currency: 'USD',
            savingsPlanType: 'Compute',
            paymentOption: 'No Upfront',
            state: 'active',
          },
        ],
        nextToken: 'n',
      })
      .on(DescribeSavingsPlansCommand, { nextToken: 'n' })
      .resolves({
        savingsPlans: [{ savingsPlanId: 'sp-2', end: '2028-01-01T00:00:00Z', state: 'queued' }],
      });
    const drafts = await collect(savingsPlans, ctx('us-east-1'));
    expect(drafts.map((x) => [x.resourceRef.name, x.details.commitmentPerHour])).toEqual([
      ['sp-1', '1.25'],
      ['sp-2', '0'],
    ]);
  });
});

describe('reservations (shared helper)', () => {
  it('EC2: active only, uses End', async () => {
    ec2.on(DescribeReservedInstancesCommand).resolves({
      ReservedInstances: [
        {
          ReservedInstancesId: 'ri-1',
          Start: d('2025-11-01'),
          End: d('2026-11-01'),
          Duration: 31536000,
          InstanceType: 'm7g.large',
          InstanceCount: 2,
          Tags: [{ Key: 'owner', Value: 'alice' }],
        },
      ],
    });
    const [x] = await collect(reservedEc2);
    expect(x).toMatchObject({
      dueAt: d('2026-11-01'),
      owner: 'alice',
      details: { resourceType: 'm7g.large', count: 2 },
    });
    expect(ec2.commandCalls(DescribeReservedInstancesCommand)[0]?.args[0].input.Filters).toEqual([
      { Name: 'state', Values: ['active'] },
    ]);
  });

  it('RDS / ElastiCache / OpenSearch: start + duration, active only, paginated', async () => {
    rds
      .on(DescribeReservedDBInstancesCommand)
      .resolves({
        ReservedDBInstances: [
          {
            ReservedDBInstanceId: 'r1',
            ReservedDBInstanceArn: 'arn:ri/r1',
            StartTime: d('2026-01-01'),
            Duration: 31536000,
            State: 'active',
            DBInstanceClass: 'db.r7g.large',
          },
        ],
        Marker: 'm',
      })
      .on(DescribeReservedDBInstancesCommand, { Marker: 'm' })
      .resolves({
        ReservedDBInstances: [
          {
            ReservedDBInstanceId: 'r2',
            StartTime: d('2020-01-01'),
            Duration: 31536000,
            State: 'retired',
          },
        ],
      });
    ec.on(DescribeReservedCacheNodesCommand).resolves({
      ReservedCacheNodes: [
        {
          ReservedCacheNodeId: 'c1',
          StartTime: d('2026-02-01'),
          Duration: 94608000,
          State: 'active',
          CacheNodeCount: 3,
        },
      ],
    });
    os.on(DescribeOsReservedCommand).resolves({
      ReservedInstances: [
        {
          ReservedInstanceId: 'o1',
          StartTime: d('2026-03-01'),
          Duration: 31536000,
          State: 'active',
          InstanceCount: 1,
        },
      ],
    });

    expect(
      (await collect(reservedRds)).map((x) => [
        x.resourceRef.id,
        x.dueAt?.toISOString().slice(0, 10),
      ]),
    ).toEqual([['arn:ri/r1', '2027-01-01']]);
    expect(
      (await collect(reservedElastiCache)).map((x) => x.dueAt?.toISOString().slice(0, 10)),
    ).toEqual(['2029-01-31']);
    expect(
      (await collect(reservedOpenSearch)).map((x) => x.dueAt?.toISOString().slice(0, 10)),
    ).toEqual(['2027-03-01']);
  });
});

describe('aws.eks.version_support', () => {
  const clusters = () => {
    eks.on(ListClustersCommand).resolves({ clusters: ['old', 'new'] });
    eks.on(DescribeClusterCommand, { name: 'old' }).resolves({
      cluster: {
        name: 'old',
        arn: 'arn:eks/old',
        version: '1.33',
        upgradePolicy: { supportType: 'EXTENDED' },
      },
    });
    eks.on(DescribeClusterCommand, { name: 'new' }).resolves({
      cluster: { name: 'new', arn: 'arn:eks/new', version: '1.36', tags: { owner: 'platform' } },
    });
  };

  it('uses live version dates; past standard support => due at end of extended support', async () => {
    clusters();
    eks.on(DescribeClusterVersionsCommand).resolves({
      clusterVersions: [
        {
          clusterVersion: '1.33',
          endOfStandardSupportDate: d('2026-07-29'),
          endOfExtendedSupportDate: d('2027-07-29'),
        },
        {
          clusterVersion: '1.36',
          endOfStandardSupportDate: d('2027-08-02'),
          endOfExtendedSupportDate: d('2028-08-02'),
        },
      ],
    });
    const drafts = await collect(eksVersionSupport);
    expect(
      drafts.map((x) => [
        x.resourceRef.name,
        x.dueAt?.toISOString().slice(0, 10),
        x.modifiers,
        x.details.source,
        x.owner,
      ]),
    ).toEqual([
      ['old', '2027-07-29', ['extended_support'], 'api', undefined],
      ['new', '2027-08-02', [], 'api', 'platform'],
    ]);
  });

  it('falls back to the curated dataset when DescribeClusterVersions is denied', async () => {
    clusters();
    eks
      .on(DescribeClusterVersionsCommand)
      .rejects(Object.assign(new Error('x'), { name: 'AccessDeniedException' }));
    const drafts = await collect(eksVersionSupport);
    expect(drafts.map((x) => [x.dueAt?.toISOString().slice(0, 10), x.details.source])).toEqual([
      ['2027-07-29', 'dataset'],
      ['2027-08-02', 'dataset'],
    ]);
  });
});

describe('aws.rds.engine_support', () => {
  it('reports clusters once (not their members), skips non-open-source engines, API first then dataset', async () => {
    rds.on(DescribeDBClustersCommand).resolves({
      DBClusters: [
        {
          DBClusterIdentifier: 'aur',
          DBClusterArn: 'arn:cluster/aur',
          Engine: 'aurora-mysql',
          EngineVersion: '8.0.mysql_aurora.3.10.0',
        },
      ],
    });
    rds.on(DescribeDBInstancesCommand).resolves({
      DBInstances: [
        {
          DBInstanceIdentifier: 'aur-1',
          DBInstanceArn: 'arn:db/aur-1',
          Engine: 'aurora-mysql',
          EngineVersion: '8.0.mysql_aurora.3.10.0',
          DBClusterIdentifier: 'aur',
        },
        {
          DBInstanceIdentifier: 'pg',
          DBInstanceArn: 'arn:db/pg',
          Engine: 'postgres',
          EngineVersion: '13.23',
          TagList: [{ Key: 'team', Value: 'data' }],
        },
        {
          DBInstanceIdentifier: 'ora',
          DBInstanceArn: 'arn:db/ora',
          Engine: 'oracle-ee',
          EngineVersion: '19.0.0.0',
        },
      ],
    });
    rds
      .on(DescribeDBMajorEngineVersionsCommand, { Engine: 'postgres', MajorEngineVersion: '13' })
      .resolves({
        DBMajorEngineVersions: [
          {
            Engine: 'postgres',
            MajorEngineVersion: '13',
            SupportedEngineLifecycles: [
              {
                LifecycleSupportName: 'open-source-rds-standard-support',
                LifecycleSupportStartDate: d('2021-02-24'),
                LifecycleSupportEndDate: d('2026-02-28'),
              },
              {
                LifecycleSupportName: 'open-source-rds-extended-support',
                LifecycleSupportStartDate: d('2026-03-01'),
                LifecycleSupportEndDate: d('2029-02-28'),
              },
            ],
          },
        ],
      });
    rds
      .on(DescribeDBMajorEngineVersionsCommand, { Engine: 'aurora-mysql' })
      .rejects(new Error('boom'));

    const drafts = await collect(rdsEngineSupport);
    expect(
      drafts.map((x) => [
        x.resourceRef.name,
        x.generation,
        x.dueAt?.toISOString().slice(0, 10),
        x.modifiers,
        x.details.source,
        x.owner,
      ]),
    ).toEqual([
      ['aur', 'aurora-mysql:8.0', '2028-04-30', [], 'dataset', undefined],
      ['pg', 'postgres:13', '2029-02-28', ['extended_support'], 'api', 'data'],
    ]);
  });

  it.each([
    ['postgres', '16.4', '16'],
    ['postgres', '9.6.24', '9.6'],
    ['aurora-postgresql', '15.10', '15'],
    ['mysql', '8.0.39', '8.0'],
    ['aurora-mysql', '5.7.mysql_aurora.2.12.2', '5.7'],
    ['mariadb', '10.11.6', '10.11'],
  ])('majorVersion(%s, %s) = %s', (engine, version, major) => {
    expect(majorVersion(engine, version)).toBe(major);
  });
});

describe('aws.lambda.runtime_deprecation', () => {
  it('dates from the curated dataset; skips images and unscheduled runtimes', async () => {
    lambda
      .on(ListFunctionsCommand)
      .resolves({
        Functions: [
          { FunctionName: 'old', FunctionArn: 'arn:fn/old', Runtime: 'nodejs20.x' },
          { FunctionName: 'ancient', FunctionArn: 'arn:fn/ancient', Runtime: 'python3.6' },
          { FunctionName: 'image', FunctionArn: 'arn:fn/image' },
          // A runtime newer than the SDK and the dataset: the API returns it as a plain string.
          { FunctionName: 'fresh', FunctionArn: 'arn:fn/fresh', Runtime: 'nodejs28.x' as Runtime },
        ],
        NextMarker: 'm',
      })
      .on(ListFunctionsCommand, { Marker: 'm' })
      .resolves({
        Functions: [{ FunctionName: 'py', FunctionArn: 'arn:fn/py', Runtime: 'python3.12' }],
      });
    const drafts = await collect(lambdaRuntime);
    expect(
      drafts.map((x) => [x.resourceRef.name, x.dueAt?.toISOString().slice(0, 10), x.modifiers]),
    ).toEqual([
      ['old', '2026-04-30', []],
      ['ancient', '2022-07-18', ['updates_blocked']],
      ['py', '2028-10-31', []],
    ]);
  });

  it('never carries Lambda environment variables into findings (whitepaper claim)', async () => {
    lambda.on(ListFunctionsCommand).resolves({
      Functions: [
        {
          FunctionName: 'old',
          FunctionArn: 'arn:fn/old',
          Runtime: 'nodejs20.x',
          Environment: { Variables: { DB_PASSWORD: 'env-secret-value' } },
        },
      ],
    });
    const drafts = await collect(lambdaRuntime);
    expect(drafts).toHaveLength(1);
    expect(JSON.stringify(drafts)).not.toMatch(/env-secret-value|DB_PASSWORD/);
  });
});

describe('ownerIndex (tagging API)', () => {
  it('pages per routing key; earlier keys win; keeps only the routing value', async () => {
    tagging
      .on(GetResourcesCommand, { TagFilters: [{ Key: 'owner' }] })
      .resolves({
        ResourceTagMappingList: [
          {
            ResourceARN: 'arn:a',
            Tags: [
              { Key: 'owner', Value: 'alice' },
              { Key: 'secret-ish', Value: 'x' },
            ],
          },
        ],
        PaginationToken: 'p',
      })
      .on(GetResourcesCommand, { TagFilters: [{ Key: 'owner' }], PaginationToken: 'p' })
      .resolves({
        ResourceTagMappingList: [
          { ResourceARN: 'arn:c', Tags: [{ Key: 'owner', Value: 'carol' }] },
        ],
      });
    tagging.on(GetResourcesCommand, { TagFilters: [{ Key: 'team' }] }).resolves({
      ResourceTagMappingList: [
        { ResourceARN: 'arn:a', Tags: [{ Key: 'team', Value: 'web' }] },
        { ResourceARN: 'arn:b', Tags: [{ Key: 'team', Value: 'data' }] },
      ],
    });
    const a = ctx().aws;
    if (!a) throw new Error('no aws ctx');
    expect(Object.fromEntries(await ownerIndex(a, ['owner', 'team']))).toEqual({
      'arn:a': 'alice',
      'arn:b': 'data',
      'arn:c': 'carol',
    });
  });
});

describe('aws.rds.pending_maintenance', () => {
  it('dates by forced > auto-applied > scheduled; undated actions get a low severity', async () => {
    rds.on(DescribePendingMaintenanceActionsCommand).resolves({
      PendingMaintenanceActions: [
        {
          ResourceIdentifier: `arn:aws:rds:eu-north-1:${ACCOUNT}:db:orders`,
          PendingMaintenanceActionDetails: [
            {
              Action: 'db-upgrade',
              Description: 'Automatic minor version upgrade to postgres 16.9',
              AutoAppliedAfterDate: d('2026-12-01'),
              ForcedApplyDate: d('2026-11-20'),
            },
            { Action: 'system-update', Description: 'New Operating System update' },
          ],
        },
        {
          ResourceIdentifier: `arn:aws:rds:eu-north-1:${ACCOUNT}:cluster:billing`,
          PendingMaintenanceActionDetails: [
            {
              Action: 'system-update',
              CurrentApplyDate: d('2026-10-30'),
              OptInStatus: 'next-maintenance',
            },
          ],
        },
      ],
    });
    const drafts = await collect(rdsPendingMaintenance);
    expect(
      drafts.map((x) => [
        x.resourceRef.type,
        x.resourceRef.name,
        x.kind,
        x.dueAt?.toISOString().slice(0, 10) ?? null,
        x.severity,
      ]),
    ).toEqual([
      ['rds:db', 'orders', 'upgrade', '2026-11-20', 'low'],
      ['rds:db', 'orders', 'upgrade', null, 'low'],
      ['rds:cluster', 'billing', 'upgrade', '2026-10-30', 'low'],
    ]);
  });
});

describe('aws.elasticache.engine_support', () => {
  it('one finding per replication group; Redis OSS 5 is past standard support; no dates for Valkey/Memcached', async () => {
    ec.on(DescribeCacheClustersCommand).resolves({
      CacheClusters: [
        {
          CacheClusterId: 'sessions-001',
          ReplicationGroupId: 'sessions',
          Engine: 'redis',
          EngineVersion: '6.2.6',
        },
        {
          CacheClusterId: 'sessions-002',
          ReplicationGroupId: 'sessions',
          Engine: 'redis',
          EngineVersion: '6.2.6',
        },
        {
          CacheClusterId: 'legacy',
          ARN: `arn:aws:elasticache:eu-north-1:${ACCOUNT}:cluster:legacy`,
          Engine: 'redis',
          EngineVersion: '5.0.6',
        },
        {
          CacheClusterId: 'fresh-001',
          ReplicationGroupId: 'fresh',
          Engine: 'valkey',
          EngineVersion: '8.1',
        },
        { CacheClusterId: 'memo', Engine: 'memcached', EngineVersion: '1.6.22' },
      ],
    });
    const drafts = await collect(elastiCacheEngineSupport);
    expect(
      drafts.map((x) => [
        x.resourceRef.type,
        x.resourceRef.name,
        x.dueAt?.toISOString().slice(0, 10),
        x.modifiers,
      ]),
    ).toEqual([
      ['elasticache:replication-group', 'sessions', '2027-01-31', []],
      ['elasticache:cluster', 'legacy', '2029-01-31', ['extended_support']],
    ]);
    expect(drafts[0]?.resourceRef.id).toBe(
      `arn:aws:elasticache:eu-north-1:${ACCOUNT}:replicationgroup:sessions`,
    );
  });
});

describe('aws.elasticache.service_updates', () => {
  it('asks only for available, not-yet-applied updates; due at recommended apply-by', async () => {
    ec.on(DescribeUpdateActionsCommand).resolves({
      UpdateActions: [
        {
          ReplicationGroupId: 'sessions',
          ServiceUpdateName: 'elasticache-20260910-arm',
          ServiceUpdateType: 'security-update',
          ServiceUpdateSeverity: 'medium',
          ServiceUpdateRecommendedApplyByDate: d('2026-10-26'),
          UpdateActionStatus: 'not-applied',
          Engine: 'redis',
        },
        {
          CacheClusterId: 'memo',
          ServiceUpdateName: 'elasticache-redis-oss-v6-eol-cache-clusters',
          // Real API value (see `describe-service-updates`); the SDK enum lists only security-update.
          ServiceUpdateType: 'engine-major-version-update' as unknown as ServiceUpdateType,
          ServiceUpdateRecommendedApplyByDate: d('2027-02-20'),
          UpdateActionStatus: 'scheduled',
        },
        {
          ReplicationGroupId: 'done',
          ServiceUpdateName: 'elasticache-20260910-arm',
          UpdateActionStatus: 'complete',
        },
      ],
    });
    const drafts = await collect(elastiCacheServiceUpdates);
    const input = ec.commandCalls(DescribeUpdateActionsCommand)[0]?.args[0].input;
    expect(input?.ServiceUpdateStatus).toEqual(['available']);
    // AWS: "Update action status needs to be provided together with service update name".
    expect(input?.UpdateActionStatus).toBeUndefined();
    expect(input?.ServiceUpdateName).toBeUndefined();
    expect(
      drafts.map((x) => [
        x.resourceRef.type,
        x.resourceRef.name,
        x.kind,
        x.generation,
        x.dueAt?.toISOString().slice(0, 10),
      ]),
    ).toEqual([
      [
        'elasticache:replication-group',
        'sessions',
        'upgrade',
        'elasticache-20260910-arm',
        '2026-10-26',
      ],
      [
        'elasticache:cluster',
        'memo',
        'upgrade',
        'elasticache-redis-oss-v6-eol-cache-clusters',
        '2027-02-20',
      ],
    ]);
  });
});

describe('aws.dynamodb.legacy_global_tables', () => {
  it('pages through Legacy global tables and reports each once, from its first replica Region', async () => {
    ddb
      .on(ListGlobalTablesCommand)
      .resolves({
        GlobalTables: [
          {
            GlobalTableName: 'carts',
            ReplicationGroup: [{ RegionName: 'us-east-1' }, { RegionName: 'eu-north-1' }],
          },
        ],
        LastEvaluatedGlobalTableName: 'carts',
      })
      .on(ListGlobalTablesCommand, { ExclusiveStartGlobalTableName: 'carts' })
      .resolves({
        GlobalTables: [
          {
            GlobalTableName: 'orders',
            ReplicationGroup: [{ RegionName: 'us-west-2' }, { RegionName: 'us-east-1' }],
          },
        ],
      });
    const here = await collect(dynamoDbLegacyGlobalTables);
    expect(
      here.map((x) => [x.resourceRef.name, x.resourceRef.region, x.dueAt, x.severity, x.kind]),
    ).toEqual([['carts', undefined, null, 'low', 'upgrade']]);
    expect(here[0]?.details).toEqual({
      globalTableName: 'carts',
      version: '2017.11.29',
      replicaRegions: ['eu-north-1', 'us-east-1'],
    });
    const east = await collect(dynamoDbLegacyGlobalTables, ctx('us-east-1'));
    expect(east.map((x) => x.resourceRef.name)).toEqual(['orders']);
  });
});
