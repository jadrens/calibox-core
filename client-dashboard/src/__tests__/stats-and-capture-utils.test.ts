import { describe, expect, it } from 'vitest';

import type { StatsBucket, StatsConfigFlags } from '~/api/stats';
import {
  formatCaDate,
  formatCaptureTime,
  formatFrameDirection,
  formatTimestampMs,
  getStatusCategory,
} from '~/modules/capture/utils';
import { filterAndSortBuckets, isDimensionCollectorEnabled } from '~/modules/stats/utils';

const bucket = (
  key: string,
  upload: number,
  download: number,
  connections: number,
  active: number,
): StatsBucket => ({ key, upload, download, connections, active });

const BUCKETS = [bucket('b', 1, 9, 3, 0), bucket('a', 5, 5, 3, 2), bucket('c', 2, 3, 7, 1)];

const order = (key: Parameters<typeof filterAndSortBuckets>[2]['key'], dir: 'asc' | 'desc') =>
  filterAndSortBuckets(BUCKETS, '', { key, dir })
    .rows.map((row) => row.key)
    .join('');

describe('statistics table', () => {
  it('sorts by every column and breaks ties by traffic, connections and name', () => {
    expect(order('key', 'asc')).toBe('abc');
    expect(order('upload', 'desc')).toBe('acb');
    expect(order('download', 'desc')).toBe('bac');
    expect(order('active', 'desc')).toBe('acb');
    expect(order('connections', 'asc')).toBe('abc');
    expect(order('total', 'desc')).toBe('abc');
  });

  it('counts only the matching rows', () => {
    const none = filterAndSortBuckets(BUCKETS, 'nothing', { key: 'total', dir: 'desc' });
    expect(none.rows).toEqual([]);
    expect(none.dimensionTotal).toBe(25);
    expect(none.maxRowTraffic).toBe(0);
    const empty = filterAndSortBuckets([bucket('x', 0, 0, 1, 0)], '', { key: 'key', dir: 'asc' });
    expect(empty.rows[0].share).toBe(0);
  });

  it('knows which dimensions the core collects', () => {
    const config: StatsConfigFlags = {
      persist: false,
      history: true,
      users: false,
      connections: true,
      apps: true,
    };
    expect(isDimensionCollectorEnabled('users')).toBe(true);
    expect(isDimensionCollectorEnabled('users', config)).toBe(false);
    expect(isDimensionCollectorEnabled('apps', config)).toBe(true);
    expect(isDimensionCollectorEnabled('domains', config)).toBe(true);
  });
});

describe('capture formatting', () => {
  it('sorts status codes into categories', () => {
    const categories = [200, 301, 404, 503, 101].map((status) => getStatusCategory(status, null));
    expect(categories).toEqual(['2xx', '3xx', '4xx', '5xx', 'other']);
    expect(getStatusCategory(200, 'reset')).toBe('err');
  });

  it('formats times and keeps what it cannot parse', () => {
    const date = new Date(2026, 0, 2, 3, 4, 5, 6);
    expect(formatCaptureTime(date.toISOString())).toBe('03:04:05.006');
    expect(formatTimestampMs(date.getTime())).toBe('03:04:05.006');
    expect(formatCaptureTime('soon')).toBe('soon');
    expect(formatTimestampMs(Number.NaN)).toBe('NaN');
    expect(formatCaDate(undefined)).toBe('');
    expect(formatCaDate('soon')).toBe('soon');
  });

  it('reads the direction of a frame', () => {
    for (const dir of ['c2s', 'client_to_server', 'OUT', ' tx ']) {
      expect(formatFrameDirection(dir).isC2S).toBe(true);
    }
    expect(formatFrameDirection('s2c').isC2S).toBe(false);
  });
});
