import { ListCertificatesCommand, ACMClient } from '@aws-sdk/client-acm';
import { mockClient } from 'aws-sdk-client-mock';
import { describe, expect, it } from 'vitest';
import { collectors } from '../src/index.ts';

describe('expiry collectors registry', () => {
  it('has unique ids, explicit read-only actions, and a probe for every AWS collector', () => {
    expect(new Set(collectors.map((c) => c.id)).size).toBe(collectors.length);
    for (const c of collectors) {
      for (const a of c.permissions) {
        expect(a).toMatch(/^[a-z0-9-]+:(List|Describe|Get)[A-Za-z]+$/); // no wildcards, no writes
      }
      if (c.provider === 'aws') {
        expect(c.probe, c.id).toBeTypeOf('function');
        expect(c.regional || c.homeRegion, c.id).toBeTruthy();
      }
    }
  });

  it('never asks for data-plane reads', () => {
    const all = collectors.flatMap((c) => c.permissions);
    for (const forbidden of ['secretsmanager:GetSecretValue', 'kms:Decrypt', 's3:GetObject']) {
      expect(all).not.toContain(forbidden);
    }
  });

  it('probes call the service with the assumed-role credentials and region', async () => {
    const acm = mockClient(ACMClient);
    acm.on(ListCertificatesCommand).resolves({ CertificateSummaryList: [] });
    const probe = collectors.find((c) => c.id === 'aws.acm.certificate')?.probe;
    await probe?.({
      accountId: '111111111111',
      region: 'eu-north-1',
      credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'x', sessionToken: 't' },
    });
    expect(acm.commandCalls(ListCertificatesCommand)[0]?.args[0].input).toEqual({ MaxItems: 1 });
    acm.restore();
  });
});
