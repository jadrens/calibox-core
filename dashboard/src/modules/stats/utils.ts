import type { StatsBucket, StatsConfigFlags } from '~/api/stats';
import prettyBytes from '~/misc/pretty-bytes';
import type { StatDimension, StatSortKey, StatSortState } from '~/store/stats';

export type StatRow = StatsBucket & {
  total: number;
  share: number;
};

export const STAT_DIMENSIONS: StatDimension[] = [
  'outbounds',
  'apps',
  'domains',
  'inbounds',
  'users',
];

export function getDefaultStatSortDir(key: StatSortKey): 'asc' | 'desc' {
  return key === 'key' ? 'asc' : 'desc';
}

export function isDimensionCollectorEnabled(
  dim: StatDimension,
  config?: StatsConfigFlags,
): boolean {
  if (!config) return true;
  if (dim === 'apps') return config.apps;
  if (dim === 'users') return config.users;
  return config.connections;
}

export type FilteredStatSummary = {
  rows: StatRow[];
  dimensionTotal: number;
  filteredUpload: number;
  filteredDownload: number;
  maxRowTraffic: number;
};

export function filterAndSortBuckets(
  buckets: StatsBucket[],
  filterText: string,
  sort: StatSortState,
): FilteredStatSummary {
  let dimensionTotal = 0;
  for (const b of buckets) {
    dimensionTotal += b.upload + b.download;
  }

  const q = filterText.trim().toLowerCase();
  const matched: StatRow[] = [];
  let filteredUpload = 0;
  let filteredDownload = 0;
  let maxRowTraffic = 0;

  for (const b of buckets) {
    if (q) {
      const keyMatch = b.key.toLowerCase().includes(q);
      const procMatch = b.process ? b.process.toLowerCase().includes(q) : false;
      const uidMatch =
        b.uid !== null && b.uid !== undefined
          ? String(b.uid).includes(q) || `uid:${b.uid}`.includes(q)
          : false;
      if (!keyMatch && !procMatch && !uidMatch) continue;
    }
    const total = b.upload + b.download;
    const share = dimensionTotal > 0 ? total / dimensionTotal : 0;
    filteredUpload += b.upload;
    filteredDownload += b.download;
    if (total > maxRowTraffic) maxRowTraffic = total;
    matched.push({ ...b, total, share });
  }

  const sign = sort.dir === 'asc' ? 1 : -1;
  matched.sort((a, b) => {
    let cmp = 0;
    switch (sort.key) {
      case 'key':
        cmp = a.key.localeCompare(b.key);
        break;
      case 'upload':
        cmp = a.upload - b.upload;
        break;
      case 'download':
        cmp = a.download - b.download;
        break;
      case 'connections':
        cmp = a.connections - b.connections;
        break;
      case 'active':
        cmp = a.active - b.active;
        break;
      case 'total':
      default:
        cmp = a.total - b.total;
        break;
    }
    if (cmp !== 0) return cmp * sign;
    if (a.total !== b.total) return b.total - a.total;
    if (a.connections !== b.connections) return b.connections - a.connections;
    return a.key.localeCompare(b.key);
  });

  return {
    rows: matched,
    dimensionTotal,
    filteredUpload,
    filteredDownload,
    maxRowTraffic,
  };
}

export function formatBytes(n: number): string {
  const safe = Number.isFinite(n) ? Math.max(0, Math.round(n)) : 0;
  return prettyBytes(safe);
}

export function splitBytes(n: number): [string, string] {
  const parts = formatBytes(n).split(' ');
  return [parts[0] ?? '0', parts[1] ?? 'B'];
}

export function formatPercent(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio <= 0) return '0%';
  if (ratio < 0.001) return '<0.1%';
  return `${(ratio * 100).toFixed(1)}%`;
}
