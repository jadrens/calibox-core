import { atom } from 'jotai';

export type DialerViewFilter = 'all' | 'chained' | 'overridden';

export const dialerFilterText = atom('');
export const dialerViewFilterAtom = atom<DialerViewFilter>('all');
