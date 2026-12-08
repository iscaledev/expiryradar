import { describe, expect, it } from 'vitest';
import { activeChannels, activeMembers, channelTypeAllowed, withinLimit } from '../src/index.ts';

const d = (day: number) => new Date(Date.UTC(2026, 0, day));

describe('plans', () => {
  it('keeps the oldest rows within the limit, ties broken by id', () => {
    const rows = [
      { id: 'c', createdAt: d(3) },
      { id: 'b', createdAt: d(1) },
      { id: 'a', createdAt: d(1) },
    ];
    expect([...withinLimit(rows, 2)]).toEqual(['a', 'b']);
    expect(withinLimit(rows, Number.POSITIVE_INFINITY).size).toBe(3);
  });

  it('free: email always, one chat channel, no webhook / PagerDuty', () => {
    const channels = [
      { id: 'mail', type: 'email', createdAt: d(5) },
      { id: 'slack', type: 'slack', createdAt: d(1) },
      { id: 'tg', type: 'telegram', createdAt: d(2) },
      { id: 'hook', type: 'webhook', createdAt: d(1) },
      { id: 'pd', type: 'pagerduty', createdAt: d(1) },
    ];
    expect([...activeChannels('free', channels)].sort()).toEqual(['mail', 'slack']);
    expect([...activeChannels('team', channels)].sort()).toEqual(['hook', 'mail', 'slack', 'tg']);
    expect(activeChannels('business', channels).size).toBe(5);
    expect(channelTypeAllowed('team', 'pagerduty')).toBe(false);
  });

  it('members: owners always stay, then the earliest joiners', () => {
    const members = [
      { userId: 'late-owner', role: 'owner', createdAt: d(9) },
      { userId: 'early-viewer', role: 'viewer', createdAt: d(1) },
      { userId: 'admin', role: 'admin', createdAt: d(2) },
      { userId: 'newest', role: 'viewer', createdAt: d(8) },
    ];
    expect([...activeMembers('free', members)].sort()).toEqual(['early-viewer', 'late-owner']);
    // More owners than the limit: all owners keep access, nobody else.
    const owners = members.map((m) => ({ ...m, role: 'owner' }));
    expect(activeMembers('free', owners).size).toBe(4);
  });
});
