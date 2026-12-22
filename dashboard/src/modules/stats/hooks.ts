import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import * as React from 'react';

import * as statsAPI from '~/api/stats';
import type { MemorySample, StatsBucket, TrafficSample } from '~/api/stats';
import { t } from '~/misc/i18n';
import { statFilterTextAtom, statSortAtom } from '~/store/stats';
import { toast } from '~/store/toast';
import { ClashAPIConfig } from '~/types';

import { filterAndSortBuckets, FilteredStatSummary } from './utils';

export const STATS_QUERY_KEY = '/stats';

export type TrafficPoint = {
  up: number;
  down: number;
};

export function useStatsQuery(apiConfig: ClashAPIConfig, autoRefresh: boolean) {
  return useQuery({
    queryKey: [STATS_QUERY_KEY, apiConfig],
    queryFn: ({ signal }) => statsAPI.fetchStats(apiConfig, signal),
    placeholderData: keepPreviousData,
    refetchInterval: autoRefresh ? 2000 : false,
  });
}

export function useResetStats(apiConfig: ClashAPIConfig, onResetLocal?: () => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => statsAPI.resetStats(apiConfig),
    onSuccess: () => {
      onResetLocal?.();
      toast('success', t('stats_reset_success'));
      void queryClient.invalidateQueries({ queryKey: [STATS_QUERY_KEY, apiConfig] });
    },
    onError: (err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      toast('error', t('stats_reset_failed', { message }));
    },
  });
}

export function useTrafficHistory(apiConfig: ClashAPIConfig, enabled: boolean, maxPoints = 60) {
  const [samples, setSamples] = React.useState<TrafficPoint[]>([]);
  const [latest, setLatest] = React.useState<TrafficSample | null>(null);
  const [peakDown, setPeakDown] = React.useState(0);
  const [peakUp, setPeakUp] = React.useState(0);

  React.useEffect(() => {
    setSamples([]);
    setLatest(null);
    setPeakDown(0);
    setPeakUp(0);
  }, [apiConfig.baseURL, apiConfig.secret]);

  React.useEffect(() => {
    if (!enabled) return;
    return statsAPI.subscribeTraffic(apiConfig, (sample) => {
      setLatest(sample);
      setPeakDown((prev) => (sample.down > prev ? sample.down : prev));
      setPeakUp((prev) => (sample.up > prev ? sample.up : prev));
      setSamples((prev) => {
        const next = [...prev, { up: sample.up, down: sample.down }];
        return next.length > maxPoints ? next.slice(next.length - maxPoints) : next;
      });
    });
  }, [apiConfig, enabled, maxPoints]);

  const clear = React.useCallback(() => {
    setSamples([]);
    setPeakDown(0);
    setPeakUp(0);
    setLatest((prev) => (prev ? { up: 0, down: 0, upTotal: 0, downTotal: 0 } : null));
  }, []);

  return { samples, latest, peakDown, peakUp, clear };
}

export function useMemoryStream(apiConfig: ClashAPIConfig, enabled: boolean) {
  const [state, setState] = React.useState<{
    inuse: number;
    oslimit: number;
    peak: number;
    hasData: boolean;
  }>({
    inuse: 0,
    oslimit: 0,
    peak: 0,
    hasData: false,
  });

  React.useEffect(() => {
    setState({ inuse: 0, oslimit: 0, peak: 0, hasData: false });
  }, [apiConfig.baseURL, apiConfig.secret]);

  React.useEffect(() => {
    if (!enabled) return;
    return statsAPI.subscribeMemory(apiConfig, (sample: MemorySample) => {
      setState((prev) => ({
        inuse: sample.inuse,
        oslimit: sample.oslimit,
        peak: sample.inuse > prev.peak ? sample.inuse : prev.peak,
        hasData: true,
      }));
    });
  }, [apiConfig, enabled]);

  return state;
}

export function useFilteredStatRows(buckets: StatsBucket[]): FilteredStatSummary {
  const filterText = useAtomValue(statFilterTextAtom);
  const sort = useAtomValue(statSortAtom);
  return React.useMemo(
    () => filterAndSortBuckets(buckets, filterText, sort),
    [buckets, filterText, sort],
  );
}
