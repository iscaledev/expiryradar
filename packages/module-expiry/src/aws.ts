import {
  ACMClient,
  KeyAlgorithm,
  ListCertificatesCommand,
  paginateListCertificates,
} from '@aws-sdk/client-acm';
import { DynamoDBClient, ListGlobalTablesCommand } from '@aws-sdk/client-dynamodb';
import { DescribeReservedInstancesCommand, EC2Client } from '@aws-sdk/client-ec2';
import {
  DescribeClusterCommand,
  EKSClient,
  ListClustersCommand,
  paginateDescribeClusterVersions,
  paginateListClusters,
} from '@aws-sdk/client-eks';
import {
  DescribeCacheClustersCommand,
  DescribeReservedCacheNodesCommand,
  DescribeUpdateActionsCommand,
  ElastiCacheClient,
  paginateDescribeCacheClusters,
  paginateDescribeReservedCacheNodes,
  paginateDescribeUpdateActions,
  type UpdateActionStatus,
} from '@aws-sdk/client-elasticache';
import {
  GetAccessKeyLastUsedCommand,
  IAMClient,
  ListUsersCommand,
  paginateListAccessKeys,
  paginateListUsers,
} from '@aws-sdk/client-iam';
import { LambdaClient, ListFunctionsCommand, paginateListFunctions } from '@aws-sdk/client-lambda';
import {
  DescribeReservedInstancesCommand as DescribeOpenSearchReservedCommand,
  OpenSearchClient,
  paginateDescribeReservedInstances as paginateOpenSearchReserved,
} from '@aws-sdk/client-opensearch';
import {
  DescribeDBInstancesCommand,
  DescribeDBMajorEngineVersionsCommand,
  DescribePendingMaintenanceActionsCommand,
  DescribeReservedDBInstancesCommand,
  paginateDescribeDBClusters,
  paginateDescribeDBInstances,
  paginateDescribePendingMaintenanceActions,
  paginateDescribeReservedDBInstances,
  RDSClient,
} from '@aws-sdk/client-rds';
import {
  ListDomainsCommand,
  paginateListDomains,
  Route53DomainsClient,
} from '@aws-sdk/client-route-53-domains';
import { DescribeSavingsPlansCommand, SavingsplansClient } from '@aws-sdk/client-savingsplans';
import {
  ListSecretsCommand,
  paginateListSecrets,
  SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
import {
  addDays,
  DAY_MS,
  ownerOf,
  type AwsContext,
  type CollectContext,
  type Collector,
  type FindingDraft,
} from '@expiry-radar/core';
import { lifecycle, toDate } from '@expiry-radar/lifecycle-data';
import { Type, type TSchema } from 'typebox';

const cfg = (a: AwsContext) => ({ region: a.region, credentials: a.credentials, maxAttempts: 5 });

function awsOf(ctx: CollectContext): AwsContext {
  if (!ctx.aws) throw new Error('AWS collector run without an AWS context');
  return ctx.aws;
}

const strict = <T extends Parameters<typeof Type.Object>[0]>(props: T) =>
  Type.Object(props, { additionalProperties: false });
const Nullable = <T extends TSchema>(t: T) => Type.Union([t, Type.Null()]);
const isoOrNull = (d: Date | undefined) => d?.toISOString() ?? null;

function draft(
  ctx: CollectContext,
  collectorId: string,
  r: { type: string; id: string; name?: string; global?: boolean },
  d: Pick<FindingDraft, 'dueAt' | 'generation' | 'modifiers' | 'details' | 'owner'> &
    Partial<Pick<FindingDraft, 'kind' | 'severity'>>,
): FindingDraft {
  const a = awsOf(ctx);
  return {
    kind: 'expiry',
    collectorId,
    resourceRef: {
      provider: 'aws',
      accountId: a.accountId,
      ...(r.global ? {} : { region: a.region }),
      type: r.type,
      id: r.id,
      ...(r.name ? { name: r.name } : {}),
    },
    ...d,
  };
}

// ------------------------------------------------------------------ ACM

export const acmCertificate: Collector = {
  id: 'aws.acm.certificate',
  provider: 'aws',
  regional: true, // us-east-1 (CloudFront certs) is always among the enabled regions
  // ListCertificates summaries carry NotAfter/InUse/RenewalEligibility/Type: no Describe needed.
  permissions: ['acm:ListCertificates'],
  probe: (a) => new ACMClient(cfg(a)).send(new ListCertificatesCommand({ MaxItems: 1 })),
  detailsSchema: strict({
    domainName: Type.String(),
    type: Type.String(),
    status: Type.String(),
    inUse: Type.Boolean(),
    renewalEligibility: Type.String(),
    notAfter: Type.String(),
  }),
  async *collect(ctx) {
    const client = new ACMClient(cfg(awsOf(ctx)));
    // Default listing only returns RSA_2048 certs; ask for every key type.
    const Includes = { keyTypes: Object.values(KeyAlgorithm) };
    for await (const page of paginateListCertificates({ client }, { Includes })) {
      for (const c of page.CertificateSummaryList ?? []) {
        if (!c.CertificateArn || !c.NotAfter || c.Status === 'REVOKED') continue;
        const imported = c.Type === 'IMPORTED';
        yield draft(
          ctx,
          this.id,
          { type: 'acm:certificate', id: c.CertificateArn, name: c.DomainName },
          {
            dueAt: c.NotAfter,
            generation: c.NotAfter.toISOString(),
            modifiers: [
              ...(imported ? ['imported_cert'] : []), // never auto-renews
              ...(!imported && c.RenewalEligibility === 'INELIGIBLE' ? ['renewal_ineligible'] : []),
              ...(c.InUse ? [] : ['not_in_use']),
            ],
            owner: ownerOf(ctx, c.CertificateArn),
            details: {
              domainName: c.DomainName ?? '',
              type: c.Type ?? 'UNKNOWN',
              status: c.Status ?? 'UNKNOWN',
              inUse: c.InUse ?? false,
              renewalEligibility: c.RenewalEligibility ?? 'UNKNOWN',
              notAfter: c.NotAfter.toISOString(),
            },
          },
        );
      }
    }
  },
};

// ------------------------------------------------------------------ Route 53 Domains

export const route53Domain: Collector = {
  id: 'aws.route53domains.domain',
  provider: 'aws',
  regional: false,
  homeRegion: 'us-east-1',
  // DomainSummary carries Expiry/AutoRenew: GetDomainDetail (contacts = personal data) not needed.
  permissions: ['route53domains:ListDomains'],
  probe: (a) => new Route53DomainsClient(cfg(a)).send(new ListDomainsCommand({ MaxItems: 1 })),
  detailsSchema: strict({
    domainName: Type.String(),
    autoRenew: Type.Boolean(),
    transferLock: Type.Boolean(),
    expiry: Type.String(),
  }),
  async *collect(ctx) {
    const client = new Route53DomainsClient(cfg(awsOf(ctx)));
    for await (const page of paginateListDomains({ client }, {})) {
      for (const d of page.Domains ?? []) {
        if (!d.DomainName || !d.Expiry) continue;
        yield draft(
          ctx,
          this.id,
          { type: 'route53domains:domain', id: d.DomainName, global: true },
          {
            dueAt: d.Expiry,
            generation: d.Expiry.toISOString(),
            modifiers: d.AutoRenew === false ? ['auto_renew_off'] : [],
            owner: ownerOf(ctx, undefined),
            details: {
              domainName: d.DomainName,
              autoRenew: d.AutoRenew ?? false,
              transferLock: d.TransferLock ?? false,
              expiry: d.Expiry.toISOString(),
            },
          },
        );
      }
    }
  },
};

// ------------------------------------------------------------------ IAM access keys

export const iamAccessKeyAge: Collector = {
  id: 'aws.iam.access_key_age',
  provider: 'aws',
  regional: false,
  homeRegion: 'us-east-1',
  permissions: ['iam:ListUsers', 'iam:ListAccessKeys', 'iam:GetAccessKeyLastUsed'],
  probe: (a) => new IAMClient(cfg(a)).send(new ListUsersCommand({ MaxItems: 1 })),
  detailsSchema: strict({
    userName: Type.String(),
    accessKeyId: Type.String(),
    createdAt: Type.String(),
    lastUsedAt: Nullable(Type.String()),
    lastUsedService: Nullable(Type.String()),
    rotationPolicyDays: Type.Number(),
  }),
  async *collect(ctx) {
    const client = new IAMClient(cfg(awsOf(ctx)));
    const { accessKeyRotationDays: rotation, accessKeyUnusedDays: unusedDays } = ctx.settings;
    for await (const users of paginateListUsers({ client }, {})) {
      for (const u of users.Users ?? []) {
        if (!u.UserName) continue;
        for await (const keys of paginateListAccessKeys({ client }, { UserName: u.UserName })) {
          for (const k of keys.AccessKeyMetadata ?? []) {
            if (k.Status !== 'Active' || !k.AccessKeyId || !k.CreateDate) continue;
            const last = await client.send(
              new GetAccessKeyLastUsedCommand({ AccessKeyId: k.AccessKeyId }),
            );
            const lastUsed = last.AccessKeyLastUsed?.LastUsedDate;
            const idleSince = lastUsed ?? k.CreateDate;
            // Virtual expiry: created + rotation policy. A new key id is a new generation.
            yield draft(
              ctx,
              this.id,
              {
                type: 'iam:access-key',
                id: k.AccessKeyId,
                name: `${u.UserName}/${k.AccessKeyId}`,
                global: true,
              },
              {
                dueAt: addDays(k.CreateDate, rotation),
                generation: k.AccessKeyId,
                modifiers:
                  ctx.now.getTime() - idleSince.getTime() > unusedDays * DAY_MS ? ['unused'] : [],
                owner: ownerOf(ctx, u.Arn, u.Tags),
                details: {
                  userName: u.UserName,
                  accessKeyId: k.AccessKeyId,
                  createdAt: k.CreateDate.toISOString(),
                  lastUsedAt: isoOrNull(lastUsed),
                  lastUsedService: last.AccessKeyLastUsed?.ServiceName ?? null,
                  rotationPolicyDays: rotation,
                },
              },
            );
          }
        }
      }
    }
  },
};

// ------------------------------------------------------------------ Secrets Manager

export const secretsRotation: Collector = {
  id: 'aws.secretsmanager.rotation',
  provider: 'aws',
  regional: true,
  // Metadata only. GetSecretValue is explicitly denied in the customer template.
  permissions: ['secretsmanager:ListSecrets'],
  probe: (a) => new SecretsManagerClient(cfg(a)).send(new ListSecretsCommand({ MaxResults: 1 })),
  detailsSchema: strict({
    name: Type.String(),
    rotationEnabled: Type.Boolean(),
    lastRotatedAt: Nullable(Type.String()),
    nextRotationAt: Nullable(Type.String()),
    lastChangedAt: Nullable(Type.String()),
    createdAt: Nullable(Type.String()),
    rotationPolicyDays: Type.Number(),
  }),
  async *collect(ctx) {
    const client = new SecretsManagerClient(cfg(awsOf(ctx)));
    const policy = ctx.settings.secretRotationDays;
    for await (const page of paginateListSecrets({ client }, { IncludePlannedDeletion: false })) {
      for (const s of page.SecretList ?? []) {
        const since = s.RotationEnabled
          ? (s.LastRotatedDate ?? s.CreatedDate)
          : (s.LastChangedDate ?? s.CreatedDate); // closest proxy for "value last changed"
        if (!s.ARN || !since) continue;
        const dueAt = s.RotationEnabled
          ? (s.NextRotationDate ?? addDays(since, policy))
          : addDays(since, policy);
        yield draft(
          ctx,
          this.id,
          { type: 'secretsmanager:secret', id: s.ARN, name: s.Name },
          {
            dueAt,
            generation: since.toISOString(), // each rotation/change starts a new generation
            modifiers: s.RotationEnabled ? [] : ['rotation_disabled'],
            owner: ownerOf(ctx, s.ARN, s.Tags),
            details: {
              name: s.Name ?? '',
              rotationEnabled: s.RotationEnabled ?? false,
              lastRotatedAt: isoOrNull(s.LastRotatedDate),
              nextRotationAt: isoOrNull(s.NextRotationDate),
              lastChangedAt: isoOrNull(s.LastChangedDate),
              createdAt: isoOrNull(s.CreatedDate),
              rotationPolicyDays: policy,
            },
          },
        );
      }
    }
  },
};

// ------------------------------------------------------------------ Savings Plans

export const savingsPlans: Collector = {
  id: 'aws.savingsplans.commitment',
  provider: 'aws',
  regional: false,
  homeRegion: 'us-east-1',
  permissions: ['savingsplans:DescribeSavingsPlans'],
  probe: (a) =>
    new SavingsplansClient(cfg(a)).send(new DescribeSavingsPlansCommand({ maxResults: 1 })),
  detailsSchema: strict({
    savingsPlanType: Type.String(),
    paymentOption: Type.String(),
    commitmentPerHour: Type.String(),
    currency: Type.String(),
    start: Type.String(),
    end: Type.String(),
    state: Type.String(),
  }),
  async *collect(ctx) {
    const client = new SavingsplansClient(cfg(awsOf(ctx)));
    let nextToken: string | undefined;
    do {
      const r = await client.send(
        new DescribeSavingsPlansCommand({
          states: ['active', 'queued', 'payment-pending'],
          nextToken,
        }),
      );
      for (const sp of r.savingsPlans ?? []) {
        if (!sp.savingsPlanId || !sp.end) continue;
        yield draft(
          ctx,
          this.id,
          {
            type: 'savingsplans:savingsplan',
            id: sp.savingsPlanArn ?? sp.savingsPlanId,
            name: sp.savingsPlanId,
            global: true,
          },
          {
            dueAt: new Date(sp.end),
            generation: sp.savingsPlanId,
            modifiers: [],
            owner: ownerOf(ctx, sp.savingsPlanArn, sp.tags),
            details: {
              savingsPlanType: sp.savingsPlanType ?? 'UNKNOWN',
              paymentOption: sp.paymentOption ?? 'UNKNOWN',
              commitmentPerHour: sp.commitment ?? '0',
              currency: sp.currency ?? 'USD',
              start: sp.start ?? '',
              end: sp.end,
              state: sp.state ?? 'UNKNOWN',
            },
          },
        );
      }
      nextToken = r.nextToken;
    } while (nextToken);
  },
};

// ------------------------------------------------------------------ Reservations

const reservationDetails = strict({
  resourceType: Type.String(),
  count: Type.Number(),
  offeringType: Nullable(Type.String()),
  description: Nullable(Type.String()),
  start: Type.String(),
  end: Type.String(),
});

/** Shared shape for EC2/RDS/ElastiCache/OpenSearch reservations: due = start + duration. */
function reservation(
  ctx: CollectContext,
  collectorId: string,
  r: {
    type: string;
    id: string;
    arn?: string;
    start: Date;
    durationSeconds?: number;
    end?: Date;
    resourceType?: string;
    count?: number;
    offeringType?: string;
    description?: string;
    tags?: { Key?: string; Value?: string }[];
  },
): FindingDraft {
  const end = r.end ?? new Date(r.start.getTime() + (r.durationSeconds ?? 0) * 1000);
  return draft(
    ctx,
    collectorId,
    { type: r.type, id: r.arn ?? r.id, name: r.id },
    {
      dueAt: end,
      generation: r.id,
      modifiers: [],
      owner: ownerOf(ctx, r.arn, r.tags),
      details: {
        resourceType: r.resourceType ?? 'unknown',
        count: r.count ?? 1,
        offeringType: r.offeringType ?? null,
        description: r.description ?? null,
        start: r.start.toISOString(),
        end: end.toISOString(),
      },
    },
  );
}

export const reservedEc2: Collector = {
  id: 'aws.reserved.ec2',
  provider: 'aws',
  regional: true,
  permissions: ['ec2:DescribeReservedInstances'],
  probe: (a) => new EC2Client(cfg(a)).send(new DescribeReservedInstancesCommand({})),
  detailsSchema: reservationDetails,
  async *collect(ctx) {
    const r = await new EC2Client(cfg(awsOf(ctx))).send(
      new DescribeReservedInstancesCommand({ Filters: [{ Name: 'state', Values: ['active'] }] }),
    ); // not paginated
    for (const ri of r.ReservedInstances ?? []) {
      if (!ri.ReservedInstancesId || !ri.Start) continue;
      yield reservation(ctx, this.id, {
        type: 'ec2:reserved-instances',
        id: ri.ReservedInstancesId,
        start: ri.Start,
        end: ri.End,
        durationSeconds: ri.Duration,
        resourceType: ri.InstanceType,
        count: ri.InstanceCount,
        offeringType: ri.OfferingType,
        description: ri.ProductDescription,
        tags: ri.Tags,
      });
    }
  },
};

export const reservedRds: Collector = {
  id: 'aws.reserved.rds',
  provider: 'aws',
  regional: true,
  permissions: ['rds:DescribeReservedDBInstances'],
  probe: (a) =>
    new RDSClient(cfg(a)).send(new DescribeReservedDBInstancesCommand({ MaxRecords: 20 })),
  detailsSchema: reservationDetails,
  async *collect(ctx) {
    const client = new RDSClient(cfg(awsOf(ctx)));
    for await (const page of paginateDescribeReservedDBInstances({ client }, {})) {
      for (const ri of page.ReservedDBInstances ?? []) {
        if (ri.State !== 'active' || !ri.ReservedDBInstanceId || !ri.StartTime) continue;
        yield reservation(ctx, this.id, {
          type: 'rds:ri',
          id: ri.ReservedDBInstanceId,
          arn: ri.ReservedDBInstanceArn,
          start: ri.StartTime,
          durationSeconds: ri.Duration,
          resourceType: ri.DBInstanceClass,
          count: ri.DBInstanceCount,
          offeringType: ri.OfferingType,
          description: ri.ProductDescription,
        });
      }
    }
  },
};

export const reservedElastiCache: Collector = {
  id: 'aws.reserved.elasticache',
  provider: 'aws',
  regional: true,
  permissions: ['elasticache:DescribeReservedCacheNodes'],
  probe: (a) =>
    new ElastiCacheClient(cfg(a)).send(new DescribeReservedCacheNodesCommand({ MaxRecords: 20 })),
  detailsSchema: reservationDetails,
  async *collect(ctx) {
    const client = new ElastiCacheClient(cfg(awsOf(ctx)));
    for await (const page of paginateDescribeReservedCacheNodes({ client }, {})) {
      for (const ri of page.ReservedCacheNodes ?? []) {
        if (ri.State !== 'active' || !ri.ReservedCacheNodeId || !ri.StartTime) continue;
        yield reservation(ctx, this.id, {
          type: 'elasticache:reserved-instance',
          id: ri.ReservedCacheNodeId,
          arn: ri.ReservationARN,
          start: ri.StartTime,
          durationSeconds: ri.Duration,
          resourceType: ri.CacheNodeType,
          count: ri.CacheNodeCount,
          offeringType: ri.OfferingType,
          description: ri.ProductDescription,
        });
      }
    }
  },
};

export const reservedOpenSearch: Collector = {
  id: 'aws.reserved.opensearch',
  provider: 'aws',
  regional: true,
  permissions: ['es:DescribeReservedInstances'],
  probe: (a) =>
    new OpenSearchClient(cfg(a)).send(new DescribeOpenSearchReservedCommand({ MaxResults: 1 })),
  detailsSchema: reservationDetails,
  async *collect(ctx) {
    const client = new OpenSearchClient(cfg(awsOf(ctx)));
    for await (const page of paginateOpenSearchReserved({ client }, {})) {
      for (const ri of page.ReservedInstances ?? []) {
        if (ri.State !== 'active' || !ri.ReservedInstanceId || !ri.StartTime) continue;
        yield reservation(ctx, this.id, {
          type: 'es:reserved-instance',
          id: ri.ReservedInstanceId,
          start: ri.StartTime,
          durationSeconds: ri.Duration,
          resourceType: ri.InstanceType,
          count: ri.InstanceCount,
          offeringType: ri.PaymentOption,
          description: ri.ReservationName,
        });
      }
    }
  },
};

// ------------------------------------------------------------------ Support lifecycles

const lifecycleDetails = {
  endOfStandardSupport: Nullable(Type.String()),
  endOfExtendedSupport: Nullable(Type.String()),
  source: Type.Union([Type.Literal('api'), Type.Literal('dataset')]),
};

interface Support {
  std?: Date;
  ext?: Date;
  source: 'api' | 'dataset';
}

/** Due at end of standard support; once past it, at end of extended support (paid). */
function supportDue(now: Date, s: Support) {
  if (!s.std) return null;
  const extended = now >= s.std;
  return {
    dueAt: extended && s.ext ? s.ext : s.std,
    modifiers: extended ? ['extended_support'] : [],
    lifecycle: {
      endOfStandardSupport: s.std.toISOString(),
      endOfExtendedSupport: isoOrNull(s.ext),
      source: s.source,
    },
  };
}

function fromDataset(product: string, cycle: string): Support {
  const r = lifecycle(product, cycle);
  return {
    std: toDate(r?.standardSupportEnd),
    ext: toDate(r?.extendedSupportEnd),
    source: 'dataset',
  };
}

export const eksVersionSupport: Collector = {
  id: 'aws.eks.version_support',
  provider: 'aws',
  regional: true,
  permissions: ['eks:ListClusters', 'eks:DescribeCluster', 'eks:DescribeClusterVersions'],
  probe: (a) => new EKSClient(cfg(a)).send(new ListClustersCommand({ maxResults: 1 })),
  detailsSchema: strict({
    clusterName: Type.String(),
    version: Type.String(),
    supportType: Nullable(Type.String()),
    ...lifecycleDetails,
  }),
  async *collect(ctx) {
    const client = new EKSClient(cfg(awsOf(ctx)));
    const live = new Map<string, Support>();
    try {
      for await (const page of paginateDescribeClusterVersions({ client }, { includeAll: true })) {
        for (const v of page.clusterVersions ?? []) {
          if (v.clusterVersion) {
            live.set(v.clusterVersion, {
              std: v.endOfStandardSupportDate,
              ext: v.endOfExtendedSupportDate,
              source: 'api',
            });
          }
        }
      }
    } catch {
      // Older stacks may lack the permission: degrade to the curated dataset.
    }
    for await (const page of paginateListClusters({ client }, {})) {
      for (const name of page.clusters ?? []) {
        const { cluster } = await client.send(new DescribeClusterCommand({ name }));
        if (!cluster?.arn || !cluster.version) continue;
        const due = supportDue(
          ctx.now,
          live.get(cluster.version) ?? fromDataset('eks', cluster.version),
        );
        if (!due) continue; // unknown version
        yield draft(
          ctx,
          this.id,
          { type: 'eks:cluster', id: cluster.arn, name },
          {
            dueAt: due.dueAt,
            generation: cluster.version, // upgrading the cluster resolves this finding
            modifiers: due.modifiers,
            owner: ownerOf(ctx, cluster.arn, cluster.tags),
            details: {
              clusterName: name,
              version: cluster.version,
              supportType: cluster.upgradePolicy?.supportType ?? null,
              ...due.lifecycle,
            },
          },
        );
      }
    }
  },
};

const RDS_ENGINES = new Set(['postgres', 'mysql', 'mariadb', 'aurora-postgresql', 'aurora-mysql']);

/** "16.4" -> "16", "9.6.24" -> "9.6", "8.0.mysql_aurora.3.05.2" -> "8.0", "10.11.6" -> "10.11". */
export function majorVersion(engine: string, version: string): string {
  const parts = version.split('.');
  const pg = engine === 'postgres' || engine === 'aurora-postgresql';
  return pg && Number(parts[0]) >= 10 ? (parts[0] ?? version) : parts.slice(0, 2).join('.');
}

export const rdsEngineSupport: Collector = {
  id: 'aws.rds.engine_support',
  provider: 'aws',
  regional: true,
  permissions: [
    'rds:DescribeDBInstances',
    'rds:DescribeDBClusters',
    'rds:DescribeDBMajorEngineVersions',
  ],
  probe: (a) => new RDSClient(cfg(a)).send(new DescribeDBInstancesCommand({ MaxRecords: 20 })),
  detailsSchema: strict({
    engine: Type.String(),
    engineVersion: Type.String(),
    majorVersion: Type.String(),
    ...lifecycleDetails,
  }),
  async *collect(ctx) {
    const client = new RDSClient(cfg(awsOf(ctx)));
    const cache = new Map<string, Promise<Support>>();
    const support = (engine: string, major: string) => {
      const key = `${engine}|${major}`;
      if (!cache.has(key)) {
        cache.set(
          key,
          client
            .send(
              new DescribeDBMajorEngineVersionsCommand({
                Engine: engine,
                MajorEngineVersion: major,
              }),
            )
            .then((r): Support => {
              const cycles = r.DBMajorEngineVersions?.[0]?.SupportedEngineLifecycles ?? [];
              const end = (name: string) =>
                cycles.find((c) => c.LifecycleSupportName === name)?.LifecycleSupportEndDate;
              const std = end('open-source-rds-standard-support');
              return std
                ? { std, ext: end('open-source-rds-extended-support'), source: 'api' }
                : fromDataset(engine, major);
            })
            .catch(() => fromDataset(engine, major)),
        );
      }
      return cache.get(key) ?? Promise.resolve(fromDataset(engine, major));
    };

    const resources: {
      arn: string;
      name: string;
      engine: string;
      version: string;
      tags?: { Key?: string; Value?: string }[];
    }[] = [];
    for await (const page of paginateDescribeDBClusters({ client }, {})) {
      for (const c of page.DBClusters ?? []) {
        if (c.DBClusterArn && c.Engine && c.EngineVersion && RDS_ENGINES.has(c.Engine)) {
          resources.push({
            arn: c.DBClusterArn,
            name: c.DBClusterIdentifier ?? c.DBClusterArn,
            engine: c.Engine,
            version: c.EngineVersion,
            tags: c.TagList,
          });
        }
      }
    }
    for await (const page of paginateDescribeDBInstances({ client }, {})) {
      for (const i of page.DBInstances ?? []) {
        // Cluster members are reported once, at cluster level.
        if (i.DBClusterIdentifier || !i.DBInstanceArn || !i.Engine || !i.EngineVersion) continue;
        if (RDS_ENGINES.has(i.Engine)) {
          resources.push({
            arn: i.DBInstanceArn,
            name: i.DBInstanceIdentifier ?? i.DBInstanceArn,
            engine: i.Engine,
            version: i.EngineVersion,
            tags: i.TagList,
          });
        }
      }
    }

    for (const r of resources) {
      const major = majorVersion(r.engine, r.version);
      const due = supportDue(ctx.now, await support(r.engine, major));
      if (!due) continue;
      yield draft(
        ctx,
        this.id,
        { type: 'rds:db', id: r.arn, name: r.name },
        {
          dueAt: due.dueAt,
          generation: `${r.engine}:${major}`, // a major upgrade resolves this finding
          modifiers: due.modifiers,
          owner: ownerOf(ctx, r.arn, r.tags),
          details: {
            engine: r.engine,
            engineVersion: r.version,
            majorVersion: major,
            ...due.lifecycle,
          },
        },
      );
    }
  },
};

export const lambdaRuntime: Collector = {
  id: 'aws.lambda.runtime_deprecation',
  provider: 'aws',
  regional: true,
  permissions: ['lambda:ListFunctions'],
  probe: (a) => new LambdaClient(cfg(a)).send(new ListFunctionsCommand({ MaxItems: 1 })),
  detailsSchema: strict({
    functionName: Type.String(),
    runtime: Type.String(),
    deprecationDate: Type.String(),
    blockCreate: Nullable(Type.String()),
    blockUpdate: Nullable(Type.String()),
  }),
  async *collect(ctx) {
    const client = new LambdaClient(cfg(awsOf(ctx)));
    for await (const page of paginateListFunctions({ client }, {})) {
      // Only FunctionArn/FunctionName/Runtime are read. ListFunctions also returns environment
      // variables; they are never inspected, logged or stored.
      for (const f of page.Functions ?? []) {
        if (!f.FunctionArn || !f.Runtime) continue; // container images have no managed runtime
        const lc = lifecycle('lambda', f.Runtime);
        const deprecation = toDate(lc?.standardSupportEnd);
        if (!lc || !deprecation) continue; // not scheduled
        const blockUpdate = toDate(lc.blockUpdate);
        yield draft(
          ctx,
          this.id,
          { type: 'lambda:function', id: f.FunctionArn, name: f.FunctionName },
          {
            dueAt: deprecation,
            generation: f.Runtime, // moving to a newer runtime resolves this finding
            modifiers: blockUpdate && ctx.now >= blockUpdate ? ['updates_blocked'] : [],
            owner: ownerOf(ctx, f.FunctionArn),
            details: {
              functionName: f.FunctionName ?? '',
              runtime: f.Runtime,
              deprecationDate: lc.standardSupportEnd ?? '',
              blockCreate: lc.blockCreate ?? null,
              blockUpdate: lc.blockUpdate ?? null,
            },
          },
        );
      }
    }
  },
};

// ------------------------------------------------------------------ RDS / Aurora maintenance

/**
 * Pending maintenance AWS will apply on its own: minor engine upgrades off deprecated minors,
 * OS and system patches, hardware maintenance. Due at the forced date (else auto-applied-after,
 * else the scheduled date). Covers RDS and Aurora instances and clusters.
 */
export const rdsPendingMaintenance: Collector = {
  id: 'aws.rds.pending_maintenance',
  provider: 'aws',
  regional: true,
  permissions: ['rds:DescribePendingMaintenanceActions'],
  probe: (a) =>
    new RDSClient(cfg(a)).send(new DescribePendingMaintenanceActionsCommand({ MaxRecords: 20 })),
  detailsSchema: strict({
    action: Type.String(),
    description: Nullable(Type.String()),
    optInStatus: Nullable(Type.String()),
    forcedApplyDate: Nullable(Type.String()),
    autoAppliedAfterDate: Nullable(Type.String()),
    currentApplyDate: Nullable(Type.String()),
  }),
  async *collect(ctx) {
    const client = new RDSClient(cfg(awsOf(ctx)));
    for await (const page of paginateDescribePendingMaintenanceActions({ client }, {})) {
      for (const r of page.PendingMaintenanceActions ?? []) {
        const arn = r.ResourceIdentifier;
        if (!arn) continue;
        const cluster = arn.includes(':cluster:');
        for (const m of r.PendingMaintenanceActionDetails ?? []) {
          if (!m.Action) continue;
          yield draft(
            ctx,
            this.id,
            {
              type: cluster ? 'rds:cluster' : 'rds:db',
              id: arn,
              name: arn.split(':').pop() ?? arn,
            },
            {
              kind: 'upgrade',
              dueAt: m.ForcedApplyDate ?? m.AutoAppliedAfterDate ?? m.CurrentApplyDate ?? null,
              severity: 'low', // only used when AWS has not scheduled it yet
              generation: `${m.Action}|${m.Description ?? ''}`,
              modifiers: [],
              owner: ownerOf(ctx, arn),
              details: {
                action: m.Action,
                description: m.Description ?? null,
                optInStatus: m.OptInStatus ?? null,
                forcedApplyDate: isoOrNull(m.ForcedApplyDate),
                autoAppliedAfterDate: isoOrNull(m.AutoAppliedAfterDate),
                currentApplyDate: isoOrNull(m.CurrentApplyDate),
              },
            },
          );
        }
      }
    }
  },
};

// ------------------------------------------------------------------ ElastiCache

/** "4.0.10" -> "4", "6.2" -> "6", "6.x" -> "6": ElastiCache lifecycles are per major. */
const cacheMajor = (version: string) => version.split('.')[0] ?? version;

/**
 * Engine version support for node-based caches (Redis OSS / Valkey / Memcached), one finding per
 * replication group or standalone cluster. Dates come from the curated dataset (AWS publishes
 * no lifecycle API); today only Redis OSS 4, 5 and 6 have announced dates. Serverless caches
 * run only supported versions and are left out.
 */
export const elastiCacheEngineSupport: Collector = {
  id: 'aws.elasticache.engine_support',
  provider: 'aws',
  regional: true,
  permissions: ['elasticache:DescribeCacheClusters'],
  probe: (a) =>
    new ElastiCacheClient(cfg(a)).send(new DescribeCacheClustersCommand({ MaxRecords: 20 })),
  detailsSchema: strict({
    engine: Type.String(),
    engineVersion: Type.String(),
    majorVersion: Type.String(),
    ...lifecycleDetails,
  }),
  async *collect(ctx) {
    const a = awsOf(ctx);
    const client = new ElastiCacheClient(cfg(a));
    const seen = new Set<string>();
    for await (const page of paginateDescribeCacheClusters({ client }, {})) {
      for (const c of page.CacheClusters ?? []) {
        if (!c.CacheClusterId || !c.Engine || !c.EngineVersion) continue;
        const group = c.ReplicationGroupId;
        const key = group ?? c.CacheClusterId;
        if (seen.has(key)) continue; // a replication group is reported once
        seen.add(key);
        const major = cacheMajor(c.EngineVersion);
        const due = supportDue(ctx.now, fromDataset(`elasticache-${c.Engine}`, major));
        if (!due) continue; // no announced end of support
        const arn = group
          ? `arn:aws:elasticache:${a.region}:${a.accountId}:replicationgroup:${group}`
          : (c.ARN ?? `arn:aws:elasticache:${a.region}:${a.accountId}:cluster:${key}`);
        yield draft(
          ctx,
          this.id,
          {
            type: group ? 'elasticache:replication-group' : 'elasticache:cluster',
            id: arn,
            name: key,
          },
          {
            dueAt: due.dueAt,
            generation: `${c.Engine}|${major}`, // a major upgrade (or Valkey) resolves it
            modifiers: due.modifiers,
            owner: ownerOf(ctx, arn),
            details: {
              engine: c.Engine,
              engineVersion: c.EngineVersion,
              majorVersion: major,
              ...due.lifecycle,
            },
          },
        );
      }
    }
  },
};

/** Not yet applied (completed, not-applicable and expired updates are left out). */
const PENDING_UPDATE = new Set<UpdateActionStatus | undefined>([
  'not-applied',
  'waiting-to-start',
  'in-progress',
  'stopping',
  'stopped',
  'scheduling',
  'scheduled',
]);

/**
 * Service updates not yet applied: monthly engine and security patches and the
 * end-of-life major-version updates. Due at AWS's "recommended apply by" date.
 */
export const elastiCacheServiceUpdates: Collector = {
  id: 'aws.elasticache.service_updates',
  provider: 'aws',
  regional: true,
  permissions: ['elasticache:DescribeUpdateActions'],
  probe: (a) =>
    new ElastiCacheClient(cfg(a)).send(new DescribeUpdateActionsCommand({ MaxRecords: 20 })),
  detailsSchema: strict({
    serviceUpdateName: Type.String(),
    serviceUpdateType: Nullable(Type.String()),
    serviceUpdateSeverity: Nullable(Type.String()),
    updateActionStatus: Nullable(Type.String()),
    engine: Nullable(Type.String()),
    recommendedApplyBy: Nullable(Type.String()),
  }),
  async *collect(ctx) {
    const a = awsOf(ctx);
    const client = new ElastiCacheClient(cfg(a));
    // The API rejects an UpdateActionStatus filter without a ServiceUpdateName
    // (InvalidParameterCombination), so the action status is filtered here.
    const pages = paginateDescribeUpdateActions({ client }, { ServiceUpdateStatus: ['available'] });
    for await (const page of pages) {
      for (const u of page.UpdateActions ?? []) {
        if (!PENDING_UPDATE.has(u.UpdateActionStatus)) continue;
        const group = u.ReplicationGroupId;
        const id = group ?? u.CacheClusterId;
        if (!id || !u.ServiceUpdateName) continue;
        const arn = `arn:aws:elasticache:${a.region}:${a.accountId}:${group ? 'replicationgroup' : 'cluster'}:${id}`;
        yield draft(
          ctx,
          this.id,
          {
            type: group ? 'elasticache:replication-group' : 'elasticache:cluster',
            id: arn,
            name: id,
          },
          {
            kind: 'upgrade',
            dueAt: u.ServiceUpdateRecommendedApplyByDate ?? null,
            severity: 'low',
            generation: u.ServiceUpdateName, // applying it resolves the finding
            modifiers: [],
            owner: ownerOf(ctx, arn),
            details: {
              serviceUpdateName: u.ServiceUpdateName,
              serviceUpdateType: u.ServiceUpdateType ?? null,
              serviceUpdateSeverity: u.ServiceUpdateSeverity ?? null,
              updateActionStatus: u.UpdateActionStatus ?? null,
              engine: u.Engine ?? null,
              recommendedApplyBy: isoOrNull(u.ServiceUpdateRecommendedApplyByDate),
            },
          },
        );
      }
    }
  },
};

// ------------------------------------------------------------------ DynamoDB

/**
 * Global tables still on version 2017.11.29 (Legacy). AWS announced no end date but
 * recommends 2019.11.21 (cheaper, more Regions), so this is an advisory without a due date.
 * ListGlobalTables lists only Legacy global tables; each appears in every replica Region, so
 * it is reported once, from its first replica Region.
 */
export const dynamoDbLegacyGlobalTables: Collector = {
  id: 'aws.dynamodb.legacy_global_tables',
  provider: 'aws',
  regional: true,
  permissions: ['dynamodb:ListGlobalTables'],
  probe: (a) => new DynamoDBClient(cfg(a)).send(new ListGlobalTablesCommand({ Limit: 1 })),
  detailsSchema: strict({
    globalTableName: Type.String(),
    version: Type.Literal('2017.11.29'),
    replicaRegions: Type.Array(Type.String()),
  }),
  async *collect(ctx) {
    const a = awsOf(ctx);
    const client = new DynamoDBClient(cfg(a));
    let start: string | undefined;
    do {
      const page = await client.send(
        new ListGlobalTablesCommand({ ExclusiveStartGlobalTableName: start }),
      );
      for (const t of page.GlobalTables ?? []) {
        const name = t.GlobalTableName;
        const regions = (t.ReplicationGroup ?? [])
          .map((r) => r.RegionName)
          .filter((r): r is string => !!r)
          .sort();
        if (!name || regions[0] !== a.region) continue;
        yield draft(
          ctx,
          this.id,
          {
            type: 'dynamodb:global-table',
            id: `arn:aws:dynamodb::${a.accountId}:global-table/${name}`,
            name,
            global: true,
          },
          {
            kind: 'upgrade',
            dueAt: null,
            severity: 'low',
            generation: '2017.11.29', // upgrading to 2019.11.21 resolves it
            modifiers: [],
            owner: ownerOf(ctx, `arn:aws:dynamodb:${a.region}:${a.accountId}:table/${name}`),
            details: { globalTableName: name, version: '2017.11.29', replicaRegions: regions },
          },
        );
      }
      start = page.LastEvaluatedGlobalTableName;
    } while (start);
  },
};

export const awsCollectors: readonly Collector[] = [
  acmCertificate,
  route53Domain,
  iamAccessKeyAge,
  secretsRotation,
  savingsPlans,
  reservedEc2,
  reservedRds,
  reservedElastiCache,
  reservedOpenSearch,
  eksVersionSupport,
  rdsEngineSupport,
  rdsPendingMaintenance,
  elastiCacheEngineSupport,
  elastiCacheServiceUpdates,
  dynamoDbLegacyGlobalTables,
  lambdaRuntime,
];
