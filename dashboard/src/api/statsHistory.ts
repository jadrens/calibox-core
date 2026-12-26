import { getURLAndInit, readErrorMessage } from '~/misc/request-helper';
import type { StatDimension } from '~/store/stats';
import { ClashAPIConfig } from '~/types';

import type { StatsBucket, StatsScope } from './stats';

const endpoint = '/stats/history';

export type HistoryStep = '5m' | '1h' | '1d';

export type HistoryAmount = { upload: number; download: number; connections: number };

export type HistoryPoint = HistoryAmount & { start: string };

export type HistoryResponse = HistoryAmount & {
  enabled: boolean;
  persist: boolean;
  step: HistoryStep;
  from: string;
  to: string;
  first: string | null;
  startedAt: string;
  points: HistoryPoint[];
  keys?: (HistoryAmount & { key: string })[];
};

export type HistoryQuery = {
  step: HistoryStep;
  /** 日期（YYYY-MM-DD）或 Unix 秒 */
  from: string;
  to: string;
  scope: StatsScope;
  by?: StatDimension;
  key?: string;
  limit?: number;
};

/** 旧版内核没有这个接口，返回 null */
export async function fetchStatsHistory(
  apiConfig: ClashAPIConfig,
  query: HistoryQuery,
  signal?: AbortSignal,
): Promise<HistoryResponse | null> {
  const { url, init } = getURLAndInit(apiConfig);
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined) params.set(name, String(value));
  }
  const res = await fetch(`${url}${endpoint}?${params}`, { ...init, signal });
  if (res.status === 404 || res.status === 501) return null;
  if (!res.ok) throw new Error(await readErrorMessage(res));
  return (await res.json()) as HistoryResponse;
}

export async function clearStatsHistory(apiConfig: ClashAPIConfig): Promise<void> {
  const { url, init } = getURLAndInit(apiConfig);
  const res = await fetch(url + endpoint, { ...init, method: 'DELETE' });
  if (!res.ok) throw new Error(await readErrorMessage(res));
}

export async function enableStatsHistory(
  apiConfig: ClashAPIConfig,
  persist: boolean,
): Promise<void> {
  const { url, init } = getURLAndInit(apiConfig);
  const stats = persist ? { persist: true, history: true } : { history: true };
  const res = await fetch(`${url}/configs`, {
    ...init,
    method: 'PATCH',
    body: JSON.stringify({ stats }),
  });
  if (!res.ok) throw new Error(await readErrorMessage(res));
}

export function toBuckets(keys: HistoryResponse['keys']): StatsBucket[] {
  return (keys ?? []).map((k) => ({ ...k, active: 0 }));
}
