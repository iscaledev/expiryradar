import type { Collector, InsightModule } from '@expiry-radar/core';
import { awsCollectors } from './aws.ts';
import { rdapDomainCollector, tlsEndpointCollector, type NetOptions } from './external.ts';

export * from './aws.ts';
export * from './external.ts';
export * from './tags.ts';

/** Ports for ext.tls.endpoint come from ops config (env), never from tenants. */
const allowedPorts = process.env.TLS_ALLOWED_PORTS?.split(',').map(Number);
const net: NetOptions = allowedPorts ? { allowedPorts } : {};

export const collectors: readonly Collector[] = [
  ...awsCollectors,
  tlsEndpointCollector(net),
  rdapDomainCollector(net),
];

export const expiryModule: InsightModule = {
  id: 'expiry',
  version: '1',
  collectors,
  defaultSchedule: '0 3 * * *', // daily (plus on-demand "Scan now")
};

export const modules: readonly InsightModule[] = [expiryModule];
