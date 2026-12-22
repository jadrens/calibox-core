import { useMutation, useQueryClient, useSuspenseQuery } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import * as React from 'react';

import * as dialersAPI from '~/api/dialers';
import type { DialerInfo } from '~/api/dialers';
import { t } from '~/misc/i18n';
import { readErrorMessage } from '~/misc/request-helper';
import { dialerFilterText, dialerViewFilterAtom } from '~/store/dialers';
import { toast } from '~/store/toast';
import { ClashAPIConfig } from '~/types';

export const DIALERS_QUERY_KEY = '/dialers';

export function useDialersQuery(apiConfig: ClashAPIConfig) {
  return useSuspenseQuery({
    queryKey: [DIALERS_QUERY_KEY, apiConfig],
    queryFn: () => dialersAPI.fetchDialers(apiConfig),
    staleTime: 10_000,
  });
}

export function isDialerChained(d: DialerInfo): boolean {
  return Boolean(d.now && d.now !== 'DIRECT');
}

export function useDialerSummary(dialersMap: Record<string, DialerInfo>) {
  return React.useMemo(() => {
    const all = Object.values(dialersMap);
    let chained = 0;
    let overridden = 0;
    const overriddenNames: string[] = [];
    for (const d of all) {
      if (isDialerChained(d)) chained++;
      if (d.override !== null) {
        overridden++;
        overriddenNames.push(d.name);
      }
    }
    return {
      total: all.length,
      chained,
      overridden,
      overriddenNames,
      allNames: all.map((d) => d.name).sort((a, b) => a.localeCompare(b)),
    };
  }, [dialersMap]);
}

export function resolveDialerCandidates(d: DialerInfo, allOutboundNames: string[]): string[] {
  if (d.locked) return [];
  if (Array.isArray(d.candidates)) {
    return d.candidates;
  }
  if (d.groups.length > 0) {
    const set = new Set<string>();
    for (const g of d.groups) {
      for (const m of g.all) {
        if (m !== d.name) set.add(m);
      }
    }
    return Array.from(set);
  }
  return ['DIRECT', ...allOutboundNames.filter((n) => n !== d.name)];
}

export function useFilteredDialers(dialersMap: Record<string, DialerInfo>): DialerInfo[] {
  const filterText = useAtomValue(dialerFilterText);
  const viewFilter = useAtomValue(dialerViewFilterAtom);

  return React.useMemo(() => {
    // Sort overridden first, then chained (multi-hop), then alphabetical
    const list = Object.values(dialersMap).sort((a, b) => {
      const aOver = a.override !== null ? 0 : 1;
      const bOver = b.override !== null ? 0 : 1;
      if (aOver !== bOver) return aOver - bOver;
      const aChain = isDialerChained(a) ? 0 : 1;
      const bChain = isDialerChained(b) ? 0 : 1;
      if (aChain !== bChain) return aChain - bChain;
      return a.name.localeCompare(b.name);
    });

    const byView = list.filter((d) => {
      if (viewFilter === 'chained') return isDialerChained(d);
      if (viewFilter === 'overridden') return d.override !== null;
      return true;
    });

    const q = filterText.trim().toLowerCase();
    if (!q) return byView;
    return byView.filter((d) => {
      if (
        d.name.toLowerCase().includes(q) ||
        d.default.toLowerCase().includes(q) ||
        d.selected.toLowerCase().includes(q) ||
        d.now.toLowerCase().includes(q)
      ) {
        return true;
      }
      return d.groups.some(
        (g) => g.name.toLowerCase().includes(q) || g.all.some((m) => m.toLowerCase().includes(q)),
      );
    });
  }, [dialersMap, filterText, viewFilter]);
}

export function useSetDialer(apiConfig: ClashAPIConfig) {
  const queryClient = useQueryClient();
  const queryKey = React.useMemo(() => [DIALERS_QUERY_KEY, apiConfig], [apiConfig]);

  return useMutation({
    mutationFn: async ({ name, choice }: { name: string; choice: string }) => {
      const res = await dialersAPI.setDialer(apiConfig, name, choice);
      if (!res.ok) throw new Error(await readErrorMessage(res));
    },
    onSuccess: (_data, { name, choice }) => {
      toast('success', t('dialer_set_success', { name, choice }));
    },
    onError: (err, { name }) => {
      toast('error', t('dialer_set_failed', { name, message: err.message }));
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey });
    },
  });
}

export function useResetDialer(apiConfig: ClashAPIConfig) {
  const queryClient = useQueryClient();
  const queryKey = React.useMemo(() => [DIALERS_QUERY_KEY, apiConfig], [apiConfig]);

  return useMutation({
    mutationFn: async (name: string) => {
      const res = await dialersAPI.resetDialer(apiConfig, name);
      if (!res.ok) throw new Error(await readErrorMessage(res));
    },
    onSuccess: (_data, name) => {
      toast('success', t('dialer_reset_success', { name }));
    },
    onError: (err, name) => {
      toast('error', t('dialer_reset_failed', { name, message: err.message }));
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey });
    },
  });
}

export function useResetAllDialers(apiConfig: ClashAPIConfig) {
  const queryClient = useQueryClient();
  const queryKey = React.useMemo(() => [DIALERS_QUERY_KEY, apiConfig], [apiConfig]);

  return useMutation({
    mutationFn: async (names: string[]) => {
      for (const name of names) {
        const res = await dialersAPI.resetDialer(apiConfig, name);
        if (!res.ok) throw new Error(`${name}: ${await readErrorMessage(res)}`);
      }
    },
    onSuccess: (_data, names) => {
      toast('success', t('dialer_reset_all_success', { count: names.length }));
    },
    onError: (err) => {
      toast('error', err.message);
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey });
    },
  });
}
