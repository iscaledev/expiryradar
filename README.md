# expiryradar

What expires in your AWS account, and when: certificates, end of support, reservations, keys and domains. One read-only command, no sign-up.

```console
$ expiryradar tls example.com
✓ ext.tls.endpoint

LOW       in 78d        2027-02-22  tls:endpoint  example.com:443
```

## Install

```sh
brew install iscaledev/tap/expiryradar   # macOS and Linux
npm install -g expiryradar               # Node 22+
```

Or a single binary from [Releases](https://github.com/iscaledev/expiryradar/releases) (Linux x64 and arm64, Windows x64 and, when GitHub had a runner for it, macOS on Apple silicon, with `SHA256SUMS`), for example on Linux:

```sh
curl -fsSLo expiryradar https://github.com/iscaledev/expiryradar/releases/latest/download/expiryradar-linux-x64
chmod +x expiryradar && sudo mv expiryradar /usr/local/bin/
```

The binaries are not signed with an Apple certificate, so macOS blocks a downloaded one; on a Mac use Homebrew or npm.

Without installing: `npx expiryradar …` (Node 22+), or Docker:

```sh
docker run --rm -v ~/.aws:/home/nonroot/.aws:ro ghcr.io/iscaledev/expiryradar --profile <name>
```

## Try it in 10 seconds (no AWS needed)

```sh
expiryradar tls example.com api.example.com:8443   # certificate expiry, chain, hostname
expiryradar domain example.com                     # domain registration expiry (RDAP)
```

## Scan an AWS account

```sh
expiryradar                       # the default credential chain, every enabled region
expiryradar --profile prod --regions eu-west-1,us-east-1
expiryradar --json --fail-on high # for CI: exit 1 if anything is high or critical
```

What it checks: ACM certificates; Route 53 Domains registrations; IAM access key age; Secrets Manager rotation; Savings Plans; EC2, RDS, ElastiCache and OpenSearch reservations; EKS versions; RDS and ElastiCache engine end of support; RDS pending maintenance and ElastiCache service updates; DynamoDB legacy global tables; Lambda runtime deprecation.

| Option                 | Meaning                                                                             |
| ---------------------- | ----------------------------------------------------------------------------------- |
| `--profile <name>`     | AWS profile (default: the standard credential chain)                                |
| `--regions <a,b>`      | only these regions (default: every enabled region)                                  |
| `--days <N>`           | show what is due within N days (default 90)                                         |
| `--fail-on <severity>` | exit 1 at or above it: `info`, `low`, `medium`, `high`, `critical` (default `low`)  |
| `--json`               | machine-readable output                                                             |
| `--quiet`              | no link to expiry-radar.com                                                         |
| `--offline`            | no request to expiry-radar.com; use the end-of-support data built into this release |
| `--no-progress`        | no live progress (shown only on a terminal, on stderr)                              |

Exit codes: `0` nothing at or above `--fail-on`, `1` found, `2` a check or the run failed.

A missing permission does not stop the scan: that check and region show "no access", and the end lists the IAM actions to add.

## IAM policy

Read-only and metadata-only: it never reads secret values, objects or data. Attach this to the user or role you run it with:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadMetadata",
      "Effect": "Allow",
      "Action": [
        "acm:ListCertificates",
        "dynamodb:ListGlobalTables",
        "ec2:DescribeRegions",
        "ec2:DescribeReservedInstances",
        "eks:DescribeCluster",
        "eks:DescribeClusterVersions",
        "eks:ListClusters",
        "elasticache:DescribeCacheClusters",
        "elasticache:DescribeReservedCacheNodes",
        "elasticache:DescribeUpdateActions",
        "es:DescribeReservedInstances",
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:ListUsers",
        "lambda:ListFunctions",
        "rds:DescribeDBClusters",
        "rds:DescribeDBInstances",
        "rds:DescribeDBMajorEngineVersions",
        "rds:DescribePendingMaintenanceActions",
        "rds:DescribeReservedDBInstances",
        "route53domains:ListDomains",
        "savingsplans:DescribeSavingsPlans",
        "secretsmanager:ListSecrets",
        "tag:GetResources"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NeverReadData",
      "Effect": "Deny",
      "Action": [
        "kms:Decrypt",
        "s3:GetObject",
        "secretsmanager:GetSecretValue",
        "ssm:GetParameter*"
      ],
      "Resource": "*"
    }
  ]
}
```

`tag:GetResources` reads owner tags (`owner`, `team`) to show who owns each finding.

## What it sends

Your findings, account id and regions never leave your machine. The only request that is not to AWS or a host you name is one fetch of `https://expiry-radar.com/lifecycle.json`, the latest end-of-support dates. It sends nothing but `User-Agent: expiryradar/<version> (<os>-<arch>)`. The server logs that request (with your IP address, like any web server), and that is how we count runs.

`--offline` skips it and uses the dates built into the release. If the fetch fails or takes longer than a second, the CLI uses the built-in dates too.

## JSON output

`--json` prints one object with `"schema": 1`: `findings` (severity, check, resource, region, due date, days left, owner), `checks` (`ok`, `no_access` or `error` per check and region) and `missingPermissions`. From 1.0, fields are only added within schema 1; a breaking change gets `"schema": 2`.

## Daily checks, alerts and history

The CLI is a one-off snapshot of one account. [Expiry Radar](https://expiry-radar.com/?utm_source=github) runs the same checks every day across your accounts and alerts in Slack, Teams, email, PagerDuty or Jira before the date, with history, owners and routing.

## Building from source

```sh
pnpm install
pnpm test
pnpm bundle   # apps/cli/dist/expiryradar.js
```

The code lives in `apps/cli` and `packages/*`. This repository is published from the Expiry Radar source on every release; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE). The Expiry Radar name and logo are not licensed; see [NOTICE](NOTICE).
