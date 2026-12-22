import { useMutation, useQueryClient, useSuspenseQuery } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import * as React from 'react';

import * as proxiesAPI from '~/api/proxies';
import { t } from '~/misc/i18n';
import { readErrorMessage } from '~/misc/request-helper';
import {
  delayPatchesAtom,
  proxyFilterText,
  setDelayPatch,
  setGroupTesting,
  testingGroupsAtom,
} from '~/store/proxies';
import { useStoreActions } from '~/store/StateProvider';
import { toast } from '~/store/toast';
import { DelayMapping, ProxiesMapping, ProxyItem } from '~/store/types';
import { ClashAPIConfig } from '~/types';

import {
  groupIntoDrawers,
  matchesFilter,
  mergeDelayMapping,
  parseFilterSegments,
  ProxiesAppConfig,
  retrieveGroupNamesFrom,
  splitItemsByLayout,
} from './utils';

const { useCallback, useEffect, useMemo, useRef, useState } = React;

export const PROXIES_QUERY_KEY = '/proxies';

type SwitchTo = { groupName: string; itemName: string };

export type ProxiesData = {
  proxies: ProxiesMapping;
  groupNames: string[];
  dangleProxyNames: string[];
};

async function fetchProxiesData(apiConfig: ClashAPIConfig): Promise<ProxiesData> {
  const proxiesData = await proxiesAPI.fetchProxies(apiConfig);
  const proxies: ProxiesMapping = proxiesData.proxies ?? {};
  const [groupNames, proxyNames] = retrieveGroupNamesFrom(proxies);

  return { proxies, groupNames, dangleProxyNames: proxyNames };
}

export function useProxiesQuery(apiConfig: ClashAPIConfig) {
  return useSuspenseQuery({
    queryKey: [PROXIES_QUERY_KEY, apiConfig],
    queryFn: () => fetchProxiesData(apiConfig),
    staleTime: 30_000,
  });
}

function useProxiesCache(apiConfig: ClashAPIConfig) {
  const queryClient = useQueryClient();
  const queryKey = useMemo(() => [PROXIES_QUERY_KEY, apiConfig], [apiConfig]);

  const getData = useCallback(
    () => queryClient.getQueryData<ProxiesData>(queryKey),
    [queryClient, queryKey],
  );
  const invalidate = useCallback(
    () => queryClient.invalidateQueries({ queryKey }),
    [queryClient, queryKey],
  );

  return { queryClient, queryKey, getData, invalidate };
}

export function useDelayMapping(proxies: ProxiesMapping, dataUpdatedAt: number): DelayMapping {
  const patches = useAtomValue(delayPatchesAtom);
  const cache = useRef<{
    proxies: ProxiesMapping;
    patches: DelayMapping;
    dataUpdatedAt: number;
    result: DelayMapping;
  } | null>(null);

  const prev = cache.current;
  if (
    !prev ||
    prev.proxies !== proxies ||
    prev.patches !== patches ||
    prev.dataUpdatedAt !== dataUpdatedAt
  ) {
    const result = mergeDelayMapping(prev ? prev.result : {}, proxies, patches, dataUpdatedAt);
    const next = { proxies, patches, dataUpdatedAt, result };
    cache.current = next;
    return next.result;
  }
  return prev.result;
}

/** 切换节点：先乐观改缓存，失败回滚并弹出后端给的原因（连接重置或热迁移由 calibox-core 原生接管） */
export function useSwitchProxy(apiConfig: ClashAPIConfig) {
  const { queryClient, queryKey, getData, invalidate } = useProxiesCache(apiConfig);

  const { mutate } = useMutation({
    mutationFn: async ({ groupName, itemName }: SwitchTo) => {
      const res = await proxiesAPI.requestToSwitchProxy(apiConfig, groupName, itemName);
      if (!res.ok) throw new Error(await readErrorMessage(res));
    },
    onMutate: async ({ groupName, itemName }: SwitchTo) => {
      await queryClient.cancelQueries({ queryKey });
      const snapshot = getData();
      queryClient.setQueryData<ProxiesData>(queryKey, (old) => {
        const group = old?.proxies[groupName];
        if (!old || !group?.now) return old;
        return {
          ...old,
          proxies: { ...old.proxies, [groupName]: { ...group, now: itemName } },
        };
      });
      return { snapshot };
    },
    onError: (err, { groupName }, ctx) => {
      if (ctx?.snapshot) queryClient.setQueryData(queryKey, ctx.snapshot);
      toast('error', t('switch_proxy_failed', { group: groupName, message: err.message }));
    },
    onSettled: () => invalidate(),
  });

  return useCallback(
    (groupName: string, itemName: string) => mutate({ groupName, itemName }),
    [mutate],
  );
}

/** 单个节点测速 */
export function useTestProxyLatency(apiConfig: ClashAPIConfig, appConfig: ProxiesAppConfig) {
  const { latencyTestUrl, latencyTestTimeout, latencyTestExpectedStatus } = appConfig;

  return useCallback(
    async (name: string, _providerName?: string, options?: { silent?: boolean }) => {
      setDelayPatch(name, { testing: true, failed: false });

      let delayNumber: number | undefined;
      let message = '';
      try {
        const res = await proxiesAPI.requestDelayForProxy(
          apiConfig,
          name,
          latencyTestUrl,
          latencyTestTimeout,
          latencyTestExpectedStatus,
        );
        if (res.ok) {
          const body = await res.json().catch((): undefined => undefined);
          delayNumber = body?.delay;
        } else {
          message = await readErrorMessage(res);
        }
      } catch (err) {
        message = (err as Error).message || 'Request failed';
      }

      const number = typeof delayNumber === 'number' && delayNumber > 0 ? delayNumber : undefined;
      const failed = Boolean(message) || number === undefined;
      setDelayPatch(name, { number, failed, testing: false });
      if (failed && !options?.silent) {
        toast('error', t('test_latency_failed', { name, message: message || 'Timeout' }));
      }
    },
    [apiConfig, latencyTestUrl, latencyTestTimeout, latencyTestExpectedStatus],
  );
}

async function runGroupDelayTest(
  apiConfig: ClashAPIConfig,
  appConfig: ProxiesAppConfig,
  groupName: string,
  members: string[],
  invalidate: () => Promise<void>,
  silent = false,
) {
  setGroupTesting(groupName, true);
  for (const m of members) {
    setDelayPatch(m, { testing: true, failed: false });
  }

  let message = '';
  try {
    const res = await proxiesAPI.requestDelayForGroup(
      apiConfig,
      groupName,
      appConfig.latencyTestUrl,
      appConfig.latencyTestTimeout,
      appConfig.latencyTestExpectedStatus,
    );
    if (res.ok) {
      const delays = (await res.json().catch(() => ({}))) as Record<string, number>;
      const seen = new Set<string>();
      for (const [member, d] of Object.entries(delays ?? {})) {
        seen.add(member);
        const number = typeof d === 'number' && d > 0 ? d : undefined;
        setDelayPatch(member, { number, failed: number === undefined, testing: false });
      }
      for (const m of members) {
        if (!seen.has(m)) {
          setDelayPatch(m, { testing: false });
        }
      }
    } else {
      message = await readErrorMessage(res);
      for (const m of members) {
        setDelayPatch(m, { testing: false });
      }
    }
  } catch (err) {
    message = (err as Error).message || 'Request failed';
    for (const m of members) {
      setDelayPatch(m, { testing: false });
    }
  } finally {
    setGroupTesting(groupName, false);
  }

  if (message && !silent) {
    toast('error', t('test_latency_failed', { name: groupName, message }));
  }
  await invalidate();
}

/** 单个策略组一键测速 */
export function useTestGroupLatency(
  apiConfig: ClashAPIConfig,
  appConfig: ProxiesAppConfig,
  groupName: string,
  members: string[],
): [boolean, () => void] {
  const { invalidate } = useProxiesCache(apiConfig);
  const testingMap = useAtomValue(testingGroupsAtom);
  const isTesting = Boolean(testingMap[groupName]);

  const run = useCallback(() => {
    if (isTesting) return;
    void runGroupDelayTest(apiConfig, appConfig, groupName, members, invalidate, false);
  }, [apiConfig, appConfig, groupName, members, invalidate, isTesting]);

  return [isTesting, run];
}

/** 顶栏「全部测速」：并发限制测试当前所有可见策略组 */
export function useTestAllGroupsLatency(
  apiConfig: ClashAPIConfig,
  appConfig: ProxiesAppConfig,
  groupNames: string[],
  proxies: ProxiesMapping,
): [boolean, () => void] {
  const { invalidate } = useProxiesCache(apiConfig);
  const testingMap = useAtomValue(testingGroupsAtom);
  const isTestingAny = Object.keys(testingMap).length > 0;

  const runAll = useCallback(() => {
    if (isTestingAny || groupNames.length === 0) return;
    void (async () => {
      const queue = [...groupNames];
      const concurrency = Math.min(3, queue.length);
      const workers = Array.from({ length: concurrency }, async () => {
        while (queue.length > 0) {
          const name = queue.shift();
          if (!name) break;
          const group = proxies[name] as (ProxyItem & { all?: string[] }) | undefined;
          await runGroupDelayTest(apiConfig, appConfig, name, group?.all ?? [], invalidate, true);
        }
      });
      await Promise.all(workers);
    })();
  }, [isTestingAny, groupNames, proxies, apiConfig, appConfig, invalidate]);

  return [isTestingAny, runAll];
}

function filterAvailableProxies(list: string[], delay: DelayMapping) {
  return list.filter((name) => {
    const d = delay[name];
    if (d === undefined) {
      return true;
    }
    if (d.number === 0) {
      return false;
    }
    return true;
  });
}

const ProxySortingFns = {
  Natural: (proxies: string[]) => proxies,
  NameAsc: (proxies: string[]) => {
    return proxies.sort();
  },
  NameDesc: (proxies: string[]) => {
    return proxies.sort((a, b) => {
      if (a > b) return -1;
      if (a < b) return 1;
      return 0;
    });
  },
};

type ProxySortBy = keyof typeof ProxySortingFns;

function filterAvailableProxiesAndSort(
  all: string[],
  delay: DelayMapping,
  hideUnavailableProxies: boolean,
  segments: string[],
  proxySortBy: string,
) {
  let filtered = [...all];
  if (hideUnavailableProxies) {
    filtered = filterAvailableProxies(all, delay);
  }

  if (segments.length > 0) {
    filtered = filtered.filter((name) => matchesFilter(name, segments));
  }
  const sortFn = ProxySortingFns[proxySortBy as ProxySortBy] ?? ProxySortingFns.Natural;
  return sortFn(filtered);
}

const EMPTY_SEGMENTS: string[] = [];

export function useFilterSegments(): string[] {
  const filterText = useAtomValue(proxyFilterText);
  return useMemo(() => parseFilterSegments(filterText), [filterText]);
}

export function useFilteredAndSorted(
  all: string[],
  delay: DelayMapping,
  hideUnavailableProxies: boolean,
  proxySortBy: string,
  skipTextFilter = false,
) {
  const segments = useFilterSegments();
  const effectiveSegments = skipTextFilter ? EMPTY_SEGMENTS : segments;
  const delayDep = hideUnavailableProxies ? delay : null;
  const prev = useRef<string[]>(all);
  return useMemo(() => {
    const next = filterAvailableProxiesAndSort(
      all,
      delay,
      hideUnavailableProxies,
      effectiveSegments,
      proxySortBy,
    );
    if (sameNames(prev.current, next)) return prev.current;
    prev.current = next;
    return next;
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [all, delayDep, hideUnavailableProxies, effectiveSegments, proxySortBy]);
}

function sameNames(a: string[], b: string[]) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function useGroupSearch(names: string[]) {
  const [query, setQuery] = useState('');
  const segments = useMemo(() => parseFilterSegments(query), [query]);
  const shown = useMemo(
    () => (segments.length > 0 ? names.filter((n) => matchesFilter(n, segments)) : names),
    [names, segments],
  );
  return { query, setQuery, shown };
}

export function useScrolledPast(ref: React.RefObject<HTMLElement | null>, enabled: boolean) {
  const [past, setPast] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!enabled || !el) {
      setPast(false);
      return;
    }
    let io: IntersectionObserver | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const setup = () => {
      const pageHeader = document.querySelector('header');
      const top = pageHeader
        ? Math.max(0, Math.round(pageHeader.getBoundingClientRect().bottom))
        : 0;
      io = new IntersectionObserver(
        ([entry]) => setPast(!entry.isIntersecting && entry.boundingClientRect.top < top),
        { rootMargin: `-${top}px 0px 0px 0px` },
      );
      io.observe(el);
    };
    const frame = requestAnimationFrame(() => {
      timer = setTimeout(setup, 0);
    });
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(timer);
      io?.disconnect();
    };
  }, [ref, enabled]);
  return past;
}

export function useVisibleGroupNames(groupNames: string[], proxies: ProxiesMapping): string[] {
  const segments = useFilterSegments();
  return useMemo(() => {
    if (segments.length === 0) return groupNames;
    return groupNames.filter((name) => {
      if (matchesFilter(name, segments)) return true;
      const group = proxies[name] as (ProxyItem & { all?: string[] }) | undefined;
      return (group?.all ?? []).some((n) => matchesFilter(n, segments));
    });
  }, [groupNames, proxies, segments]);
}

export function useFilterAwareCollapse({
  isOpen,
  nameMatched,
  onToggle,
}: {
  isOpen: boolean;
  nameMatched: boolean;
  onToggle: (next: boolean) => void;
}): [boolean, () => void] {
  const segments = useFilterSegments();
  const [collapseOverride, setCollapseOverride] = useState(false);

  useEffect(() => {
    setCollapseOverride(false);
  }, [segments]);

  const forceOpen = segments.length > 0 && !nameMatched && !collapseOverride;
  const effectiveIsOpen = isOpen || forceOpen;

  const toggle = useCallback(() => {
    if (forceOpen) {
      setCollapseOverride(true);
      return;
    }
    onToggle(!effectiveIsOpen);
  }, [forceOpen, effectiveIsOpen, onToggle]);

  return [effectiveIsOpen, toggle];
}

export function useProxiesPage({
  groupNames,
  proxiesLayout,
}: {
  groupNames: string[];
  proxiesLayout: string;
}) {
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const closeSettings = useCallback(() => {
    setIsSettingsOpen(false);
  }, []);
  const toggleSettings = useCallback(() => {
    setIsSettingsOpen((v) => !v);
  }, []);

  const groupEntries = useMemo(() => groupIntoDrawers(groupNames), [groupNames]);
  const drawerNames = useMemo(
    () => groupEntries.filter((entry) => entry.kind === 'drawer').map((entry) => entry.name),
    [groupEntries],
  );
  const proxyGroups = useMemo(() => {
    const formatted = groupEntries.map((entry, i) => ({ entry, i }));
    return splitItemsByLayout(formatted, proxiesLayout);
  }, [groupEntries, proxiesLayout]);

  return {
    isSettingsOpen,
    toggleSettings,
    closeSettings,
    proxyGroups,
    drawerNames,
  };
}

export function useCollapseAll({
  keys,
  collapsibleIsOpen,
}: {
  keys: string[];
  collapsibleIsOpen: Record<string, boolean>;
}): [() => void, boolean] {
  const {
    app: { updateCollapsibleIsOpenBulk },
  } = useStoreActions();

  const allCollapsed = useMemo(
    () => !keys.some((key) => collapsibleIsOpen[key]),
    [keys, collapsibleIsOpen],
  );

  const toggleAll = useCallback(() => {
    updateCollapsibleIsOpenBulk(keys, allCollapsed);
  }, [updateCollapsibleIsOpenBulk, keys, allCollapsed]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'c' && e.key !== 'C') return;
      if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing || e.defaultPrevented) return;
      if (isEditableTarget(e.target)) return;
      updateCollapsibleIsOpenBulk(keys, false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [updateCollapsibleIsOpenBulk, keys]);

  return [toggleAll, allCollapsed];
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName);
}
