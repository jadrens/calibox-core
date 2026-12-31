import { atom } from 'jotai';

import type { StatsScope } from '~/api/stats';

export type StatDimension = 'outbounds' | 'apps' | 'domains' | 'inbounds' | 'users';

export type StatSortKey = 'total' | 'download' | 'upload' | 'connections' | 'active' | 'key';

export type StatSortState = {
  key: StatSortKey;
  dir: 'asc' | 'desc';
};

export const statDimensionAtom = atom<StatDimension>('outbounds');
/** null：跟随内核，开启了持久化就看全部 */
export const statScopeAtom = atom<StatsScope | null>(null);
export const statFilterTextAtom = atom('');
export const statSortAtom = atom<StatSortState>({ key: 'total', dir: 'desc' });
