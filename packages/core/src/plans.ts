/**
 * Plans and what they include (ADR-040). The single source for limits and features: the api
 * enforces them on create, the api and worker both use `withinLimit` to pause what a plan no
 * longer covers. Nothing is deleted on a downgrade.
 */
export type Plan = 'free' | 'team' | 'business' | 'enterprise';
export type PaidPlan = 'team' | 'business';
export type BillingInterval = 'month' | 'year';

export interface PlanSpec {
  awsAccounts: number;
  externalTargets: number;
  members: number;
  /** Slack, Telegram, Teams, Discord channels. Email channels are not counted here. */
  chatChannels: number;
  webhook: boolean;
  pagerduty: boolean;
  /** Account / region routes. Without it everything goes to the default routes. */
  routing: boolean;
  quietHours: boolean;
  jira: boolean;
  /** First support response within N business days (Mon–Fri, Europe/Berlin); null: none. */
  supportSlaDays: number | null;
}

const unlimited = Number.POSITIVE_INFINITY;

export const PLANS: Record<Plan, PlanSpec> = {
  free: {
    awsAccounts: 1,
    externalTargets: 10,
    members: 2,
    chatChannels: 1,
    webhook: false,
    pagerduty: false,
    routing: false,
    quietHours: false,
    jira: false,
    supportSlaDays: null,
  },
  team: {
    awsAccounts: 5,
    externalTargets: 50,
    members: 10,
    chatChannels: unlimited,
    webhook: true,
    pagerduty: false,
    routing: true,
    quietHours: true,
    jira: true,
    supportSlaDays: 2,
  },
  business: {
    awsAccounts: 25,
    externalTargets: 250,
    members: unlimited,
    chatChannels: unlimited,
    webhook: true,
    pagerduty: true,
    routing: true,
    quietHours: true,
    jira: true,
    supportSlaDays: 1,
  },
  enterprise: {
    awsAccounts: unlimited,
    externalTargets: unlimited,
    members: unlimited,
    chatChannels: unlimited,
    webhook: true,
    pagerduty: true,
    routing: true,
    quietHours: true,
    jira: true,
    supportSlaDays: 1,
  },
};

/** Every plan: a hard cap on channels of any type (unchanged from v1). */
export const MAX_CHANNELS = 10;

export const CHAT_CHANNEL_TYPES = new Set(['slack', 'telegram', 'teams', 'discord']);

/** Whether the plan allows a channel type at all (email and chat are always allowed). */
export function channelTypeAllowed(plan: Plan, type: string) {
  if (type === 'webhook') return PLANS[plan].webhook;
  if (type === 'pagerduty') return PLANS[plan].pagerduty;
  return true;
}

/** List prices in USD (the pricing page), for the staff panel's MRR estimate. */
export const PLAN_PRICES_USD: Record<PaidPlan, Record<BillingInterval, number>> = {
  team: { month: 49, year: 468 },
  business: { month: 199, year: 1908 },
};

/** Lower first: the order upgrades and downgrades are judged by. */
export const PLAN_RANK: Record<Plan, number> = { free: 0, team: 1, business: 2, enterprise: 3 };

/**
 * Ids of the rows the plan still covers: the oldest `max`, by (createdAt, id). Everything
 * else is paused (scans, deliveries) until the plan grows or older rows are deleted.
 */
export function withinLimit(rows: { id: string; createdAt: Date }[], max: number) {
  const sorted = [...rows].sort(
    (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id),
  );
  return new Set(sorted.slice(0, max).map((r) => r.id));
}

/**
 * Channels that still deliver: an allowed type, and among chat channels the oldest
 * `chatChannels`. Email channels always deliver.
 */
export function activeChannels(
  plan: Plan,
  channels: { id: string; type: string; createdAt: Date }[],
) {
  const chat = withinLimit(
    channels.filter((c) => CHAT_CHANNEL_TYPES.has(c.type)),
    PLANS[plan].chatChannels,
  );
  return new Set(
    channels
      .filter(
        (c) =>
          channelTypeAllowed(plan, c.type) && (!CHAT_CHANNEL_TYPES.has(c.type) || chat.has(c.id)),
      )
      .map((c) => c.id),
  );
}

/**
 * Members who keep access: owners always, then the earliest joiners up to the plan's limit.
 * Reaching this only happens when a plan drops outside the app (portal cancel, failed
 * payments): the app refuses a downgrade while there are too many members (ADR-040).
 */
export function activeMembers(
  plan: Plan,
  members: { userId: string; role: string; createdAt: Date }[],
) {
  const sorted = [...members].sort(
    (a, b) =>
      Number(b.role === 'owner') - Number(a.role === 'owner') ||
      a.createdAt.getTime() - b.createdAt.getTime() ||
      a.userId.localeCompare(b.userId),
  );
  const max = Math.max(PLANS[plan].members, sorted.filter((m) => m.role === 'owner').length);
  return new Set(sorted.slice(0, max).map((m) => m.userId));
}
