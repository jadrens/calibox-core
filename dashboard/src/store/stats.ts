import { atom } from 'jotai';

export type StatDimension = 'outbounds' | 'apps' | 'domains' | 'inbounds' | 'users';

export type StatSortKey = 'total' | 'download' | 'upload' | 'connections' | 'active' | 'key';

export type StatSortState = {
  key: StatSortKey;
  dir: 'asc' | 'desc';
};

export const statDimensionAtom = atom<StatDimension>('outbounds');
export const statFilterTextAtom = atom('');
export const statSortAtom = atom<StatSortState>({ key: 'total', dir: 'desc' });
