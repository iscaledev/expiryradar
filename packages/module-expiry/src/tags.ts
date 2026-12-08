import {
  paginateGetResources,
  ResourceGroupsTaggingAPIClient,
} from '@aws-sdk/client-resource-groups-tagging-api';
import type { AwsContext } from '@expiry-radar/core';

export const TAGGING_PERMISSIONS = ['tag:GetResources'];

/**
 * ARN -> owner for one region, via the Resource Groups Tagging API (one paginated call per
 * routing key instead of a ListTags call per resource). Only the routing tag value is kept.
 * Earlier keys win: ['owner', 'team'] prefers owner.
 */
export async function ownerIndex(a: AwsContext, keys: readonly string[]) {
  const client = new ResourceGroupsTaggingAPIClient({
    region: a.region,
    credentials: a.credentials,
    maxAttempts: 5,
  });
  const index = new Map<string, string>();
  for (const key of [...keys].reverse()) {
    for await (const page of paginateGetResources({ client }, { TagFilters: [{ Key: key }] })) {
      for (const r of page.ResourceTagMappingList ?? []) {
        const value = r.Tags?.find((t) => t.Key === key)?.Value;
        if (r.ResourceARN && value) index.set(r.ResourceARN, value);
      }
    }
  }
  return index;
}
