import { useQueryClient } from '@tanstack/react-query';
import { useAtom } from 'jotai';
import * as React from 'react';

import { createRouteRule, fetchRouteSlots, isCaptureUnsupportedError } from '~/api/capture';
import { ConnectionItem } from '~/api/connections';
import * as connAPI from '~/api/connections';
import * as proxiesAPI from '~/api/proxies';
import { t as translate } from '~/misc/i18n';
import { retrieveGroupNamesFrom } from '~/modules/proxies/utils';
import { RULES_QUERY_KEY } from '~/modules/rules/hooks';
import {
  closedConnectionsState,
  connectionsBackendKeyAtom,
  connectionsState,
  connectionsTotalState,
  FormattedConn,
  isRefreshPausedState,
  MAX_CLOSED_CONNECTIONS,
} from '~/store/connections';
import { toast } from '~/store/toast';
import { ClashAPIConfig } from '~/types';

import {
  ALL_SOURCE_IP,
  arrayToIdKv,
  buildHideRegExp,
  buildRouteRuleExpression,
  CONNECTION_COLUMN_MAP,
  CONNECTION_COLUMNS,
  CONNECTION_COLUMNS_DEFAULT,
  ConnectionRuleMatchType,
  ConnectionSettings,
  deriveConnectionRuleSuggestions,
  doesConnectionMatchRule,
  filterConns,
  formatConnectionDataItem,
  getInitialColumns,
  getInitialSettings,
  getInitialSourceMap,
  getNameFromSource,
  isInnerConn,
  saveColumns,
  saveSettings,
  saveSourceMap,
  SourceMapItem,
} from './utils';

const { useCallback, useEffect, useMemo, useRef, useState } = React;

export function useSourceMapState() {
  const [sourceMap, setSourceMapState] = useState<SourceMapItem[]>(() => getInitialSourceMap());

  const setSourceMap = useCallback((updater: React.SetStateAction<SourceMapItem[]>) => {
    setSourceMapState((prev) => {
      const next = typeof updater === 'function' ? updater(prev) : updater;
      saveSourceMap(next.filter((item) => item.reg || item.name));
      return next;
    });
  }, []);

  return { sourceMap, setSourceMap };
}

export function useConnectionsStream(apiConfig: ClashAPIConfig, sourceMap: SourceMapItem[]) {
  const [conns, setConns] = useAtom(connectionsState);
  const [closedConns, setClosedConns] = useAtom(closedConnectionsState);
  const [isRefreshPaused, setIsRefreshPaused] = useAtom(isRefreshPausedState);
  const [total, setTotal] = useAtom(connectionsTotalState);
  const [backendKey, setBackendKey] = useAtom(connectionsBackendKeyAtom);
  const [reConnectCount, setReConnectCount] = useState(0);
  const prevConnsRef = useRef<FormattedConn[]>(conns);
  const isRefreshPausedRef = useRef(isRefreshPaused);
  isRefreshPausedRef.current = isRefreshPaused;
  const sourceMapRef = useRef(sourceMap);
  sourceMapRef.current = sourceMap;
  const apiConfigRef = useRef(apiConfig);
  apiConfigRef.current = apiConfig;
  const nextBackendKey = `${apiConfig.baseURL}|${apiConfig.secret ?? ''}`;

  useEffect(() => {
    if (backendKey !== null && backendKey !== nextBackendKey) {
      prevConnsRef.current = [];
      setConns([]);
      setClosedConns([]);
      setTotal({ download: 0, upload: 0 });
    }
    if (backendKey !== nextBackendKey) {
      setBackendKey(nextBackendKey);
    }
  }, [backendKey, nextBackendKey, setBackendKey, setClosedConns, setConns, setTotal]);

  const toggleIsRefreshPaused = useCallback(() => {
    setIsRefreshPaused((value) => {
      const next = !value;
      isRefreshPausedRef.current = next;
      return next;
    });
  }, [setIsRefreshPaused]);

  const closeAllConnections = useCallback(() => {
    connAPI.closeAllConnections(apiConfigRef.current);
  }, []);

  const read = useCallback(
    ({
      connections,
      downloadTotal,
      uploadTotal,
    }: {
      connections: ConnectionItem[];
      downloadTotal?: number;
      uploadTotal?: number;
    }) => {
      // skip all processing while paused or in a background tab; prevConnsRef
      // keeps the last committed snapshot as the baseline, so closed
      // connections are still detected against it on the first message after
      // resuming (speeds may spike for that one tick since the byte delta
      // spans the whole gap)
      if (isRefreshPausedRef.current || document.hidden) return;

      const prevConnsKv = arrayToIdKv(prevConnsRef.current);
      const now = Date.now();
      const nextConnections =
        connections?.map((item: ConnectionItem) =>
          formatConnectionDataItem(item, prevConnsKv, now, sourceMapRef.current),
        ) ?? [];

      const nextIds = new Set<string>();
      for (const conn of nextConnections) nextIds.add(conn.id);
      const closed: FormattedConn[] = [];
      for (const connection of prevConnsRef.current) {
        if (!nextIds.has(connection.id)) closed.push(connection);
      }

      if (closed.length > 0) {
        setClosedConns((prev) => [...closed, ...prev].slice(0, MAX_CLOSED_CONNECTIONS + 1));
      }

      setTotal((prev) =>
        prev.download === downloadTotal && prev.upload === uploadTotal
          ? prev
          : { download: downloadTotal ?? 0, upload: uploadTotal ?? 0 },
      );

      if (nextConnections.length !== 0 || prevConnsRef.current.length !== 0) {
        prevConnsRef.current = nextConnections;
        setConns(nextConnections);
      }
    },
    [setClosedConns, setConns, setTotal],
  );

  useEffect(() => {
    let retryTimer: ReturnType<typeof setTimeout> | undefined;
    const unsubscribe = connAPI.fetchData(apiConfigRef.current, read, () => {
      retryTimer = setTimeout(() => {
        setReConnectCount((prev) => prev + 1);
      }, 1000);
    });
    return () => {
      if (retryTimer !== undefined) clearTimeout(retryTimer);
      unsubscribe?.();
    };
  }, [nextBackendKey, read, reConnectCount]);

  return {
    conns,
    closedConns,
    total,
    isRefreshPaused,
    toggleIsRefreshPaused,
    closeAllConnections,
  };
}

/** 已启用列（有序）与可添加列的增删改查 */
export function useConnectionColumns() {
  const [columns, setColumnsState] = useState<string[]>(() => getInitialColumns());

  const setColumns = useCallback((next: string[]) => {
    setColumnsState(next);
    saveColumns(next);
  }, []);

  const addColumn = useCallback(
    (id: string) => setColumns([...columns, id]),
    [columns, setColumns],
  );

  const removeColumn = useCallback(
    (id: string) => setColumns(columns.filter((each) => each !== id)),
    [columns, setColumns],
  );

  const reorderColumns = useCallback(
    (fromIndex: number, toIndex: number) => {
      if (fromIndex === toIndex) return;
      const next = [...columns];
      const [moved] = next.splice(fromIndex, 1);
      next.splice(toIndex, 0, moved);
      setColumns(next);
    },
    [columns, setColumns],
  );

  const resetColumns = useCallback(() => setColumns([...CONNECTION_COLUMNS_DEFAULT]), [setColumns]);

  const visibleColumns = useMemo(
    () => columns.map((id) => CONNECTION_COLUMN_MAP[id]).filter(Boolean),
    [columns],
  );

  const availableColumns = useMemo(
    () => CONNECTION_COLUMNS.filter((column) => !columns.includes(column.id)),
    [columns],
  );

  return {
    columns,
    visibleColumns,
    availableColumns,
    addColumn,
    removeColumn,
    reorderColumns,
    resetColumns,
  };
}

/** 隐藏正则 / 完整代理链等页面级设置，写 localStorage */
export function useConnectionSettings() {
  const [settings, setSettingsState] = useState<ConnectionSettings>(() => getInitialSettings());

  const updateSettings = useCallback((patch: Partial<ConnectionSettings>) => {
    setSettingsState((prev) => {
      const next = { ...prev, ...patch };
      saveSettings(next);
      return next;
    });
  }, []);

  return { settings, updateSettings };
}

export function useConnectionFilters({
  conns,
  closedConns,
  sourceMap,
  settings,
  t,
}: {
  conns: FormattedConn[];
  closedConns: FormattedConn[];
  sourceMap: SourceMapItem[];
  settings: ConnectionSettings;
  t: (key: string) => string;
}) {
  const [filterKeyword, setFilterKeyword] = useState('');
  const [filterSourceIpStr, setFilterSourceIpStr] = useState(ALL_SOURCE_IP);

  // 内部连接先整个剔掉，来源 IP 下拉里也就不会多出一项空来源
  const visibleConns = useMemo(
    () => (settings.hideInner ? conns.filter((c) => !isInnerConn(c)) : conns),
    [conns, settings.hideInner],
  );
  const visibleClosedConns = useMemo(
    () => (settings.hideInner ? closedConns.filter((c) => !isInnerConn(c)) : closedConns),
    [closedConns, settings.hideInner],
  );

  // conns changes identity every second, but the set of source IPs rarely
  // does — keep the previous array when the contents are unchanged so the
  // connIpSet memo below (and the Select consuming it) doesn't churn
  const sortedIpsRef = useRef<string[]>([]);
  const sourceIps = useMemo(() => {
    const next = Array.from(new Set(visibleConns.map((x) => x.sourceIP))).sort();
    const prev = sortedIpsRef.current;
    if (prev.length === next.length && prev.every((ip, i) => ip === next[i])) {
      return prev;
    }
    sortedIpsRef.current = next;
    return next;
  }, [visibleConns]);

  const hideRegExp = useMemo(() => buildHideRegExp(settings), [settings]);

  const filteredConns = useMemo(
    () => filterConns(visibleConns, filterKeyword, filterSourceIpStr, hideRegExp),
    [visibleConns, filterKeyword, filterSourceIpStr, hideRegExp],
  );
  const filteredClosedConns = useMemo(
    () => filterConns(visibleClosedConns, filterKeyword, filterSourceIpStr, hideRegExp),
    [visibleClosedConns, filterKeyword, filterSourceIpStr, hideRegExp],
  );

  const connIpSet = useMemo(() => {
    return [
      [ALL_SOURCE_IP, t('All')],
      ...sourceIps.map((value) => [
        value,
        getNameFromSource(value, sourceMap).trim() || t('internel'),
      ]),
    ];
  }, [sourceIps, sourceMap, t]);

  const isFiltering = filterKeyword !== '' || filterSourceIpStr !== ALL_SOURCE_IP;

  return {
    filterKeyword,
    setFilterKeyword,
    filterSourceIpStr,
    setFilterSourceIpStr,
    filteredConns,
    filteredClosedConns,
    connIpSet,
    isFiltering,
  };
}

/** 顶部四张统计卡的数据来源 */
export function useConnectionStats(
  conns: FormattedConn[],
  total: { download: number; upload: number },
) {
  return useMemo(() => {
    let downloadSpeed = 0;
    let uploadSpeed = 0;
    for (const conn of conns) {
      downloadSpeed += conn.downloadSpeedCurr ?? 0;
      uploadSpeed += conn.uploadSpeedCurr ?? 0;
    }
    return {
      activeCount: conns.length,
      downloadSpeed,
      uploadSpeed,
      downloadTotal: total.download,
      uploadTotal: total.upload,
    };
  }, [conns, total]);
}

/** 关闭连接：单条与按当前筛选批量关闭 */
export function useCloseConnections(apiConfig: ClashAPIConfig) {
  const closeConn = useCallback(
    (id: string) => {
      connAPI.closeConnById(apiConfig, id);
    },
    [apiConfig],
  );

  const closeConns = useCallback(
    (conns: FormattedConn[]) =>
      Promise.allSettled(conns.map((conn) => connAPI.closeConnById(apiConfig, conn.id))),
    [apiConfig],
  );

  return { closeConn, closeConns };
}

/** 容器宽度：列宽按它分配剩余空间 */
export function useElementWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth);
    const ro = new ResizeObserver((entries) => setWidth(entries[0].contentRect.width));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  return [ref, width] as const;
}

export type RouteTargetsMeta = {
  groups: string[];
  builtins: string[];
  outbounds: string[];
  slots: string[];
  unsupported: boolean;
};

export function useConnectionRouteRuleComposer(
  apiConfig: ClashAPIConfig,
  conn: FormattedConn | null,
  activeConns: FormattedConn[],
) {
  const queryClient = useQueryClient();
  const [meta, setMeta] = useState<RouteTargetsMeta>({
    groups: [],
    builtins: ['DIRECT', 'REJECT'],
    outbounds: [],
    slots: ['default', 'bottom'],
    unsupported: false,
  });
  const [loadingMeta, setLoadingMeta] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const suggestions = useMemo(() => (conn ? deriveConnectionRuleSuggestions(conn) : null), [conn]);

  const [matchType, setMatchType] = useState<ConnectionRuleMatchType>('DOMAIN-SUFFIX');
  const [payload, setPayload] = useState('');
  const [target, setTarget] = useState('DIRECT');
  const [slot, setSlot] = useState('default');
  const [priority, setPriority] = useState('100');
  const [note, setNote] = useState('');
  const [noResolve, setNoResolve] = useState(true);
  const [closeMatching, setCloseMatching] = useState(true);

  useEffect(() => {
    if (!suggestions) return;
    setMatchType(suggestions.defaultType);
    setPayload(suggestions.byType[suggestions.defaultType] ?? '');
    setTarget(suggestions.suggestedTarget || 'DIRECT');
    setError(null);
  }, [suggestions]);

  useEffect(() => {
    if (!conn) return;
    let cancelled = false;
    setLoadingMeta(true);
    Promise.all([
      fetchRouteSlots(apiConfig).catch((err) => {
        if (isCaptureUnsupportedError(err)) return { unsupported: true as const, slots: [] };
        return { unsupported: false as const, slots: ['default', 'bottom'] };
      }),
      proxiesAPI.fetchProxies(apiConfig).catch(() => ({ proxies: {} })),
    ])
      .then(([slotsRes, proxiesRes]) => {
        if (cancelled) return;
        const proxies = proxiesRes?.proxies ?? {};
        const [groupNames, outboundNames] = retrieveGroupNamesFrom(proxies);
        const filteredGroups = groupNames.filter((g) => g !== 'GLOBAL');
        const filteredOutbounds = outboundNames.filter(
          (n) => n !== 'DIRECT' && n !== 'REJECT' && n !== 'GLOBAL',
        );
        const slots =
          'unsupported' in slotsRes && slotsRes.unsupported
            ? []
            : slotsRes.slots && slotsRes.slots.length > 0
              ? slotsRes.slots
              : ['default', 'bottom'];
        const unsupported = 'unsupported' in slotsRes ? slotsRes.unsupported : false;

        setMeta({
          groups: filteredGroups,
          builtins: ['DIRECT', 'REJECT'],
          outbounds: filteredOutbounds,
          slots: slots.length > 0 ? slots : ['default', 'bottom'],
          unsupported,
        });

        setSlot((prev) =>
          slots.length > 0 && !slots.includes(prev)
            ? slots.includes('default')
              ? 'default'
              : slots[0]
            : prev,
        );
        setTarget((prev) => {
          if (
            prev &&
            (prev === 'DIRECT' ||
              prev === 'REJECT' ||
              filteredGroups.includes(prev) ||
              filteredOutbounds.includes(prev))
          ) {
            return prev;
          }
          return filteredGroups[0] ?? 'DIRECT';
        });
      })
      .finally(() => {
        if (!cancelled) setLoadingMeta(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apiConfig, conn]);

  const selectMatchType = useCallback(
    (nextType: ConnectionRuleMatchType) => {
      setMatchType(nextType);
      if (suggestions) {
        setPayload(suggestions.byType[nextType] ?? '');
      }
    },
    [suggestions],
  );

  const previewRule = useMemo(
    () => buildRouteRuleExpression(matchType, payload, target, noResolve),
    [matchType, noResolve, payload, target],
  );

  const submit = useCallback(async (): Promise<boolean> => {
    if (!previewRule || submitting) return false;
    setSubmitting(true);
    setError(null);
    try {
      const prio = Number.parseInt(priority, 10);
      await createRouteRule(apiConfig, {
        rule: previewRule,
        slot: slot || 'default',
        enabled: true,
        priority: Number.isNaN(prio) ? 100 : prio,
        note: note.trim() || undefined,
      });
      void queryClient.invalidateQueries({ queryKey: [RULES_QUERY_KEY, apiConfig] });

      let closedCount = 0;
      if (closeMatching) {
        const matched = activeConns.filter((c) => doesConnectionMatchRule(c, matchType, payload));
        closedCount = matched.length;
        if (matched.length > 0) {
          await Promise.allSettled(matched.map((c) => connAPI.closeConnById(apiConfig, c.id)));
        }
      }

      toast(
        'success',
        closedCount > 0
          ? translate('conn_rule_created_and_closed', { rule: previewRule, count: closedCount })
          : `${translate('route_rules_created')}: ${previewRule}`,
      );
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      return false;
    } finally {
      setSubmitting(false);
    }
  }, [
    activeConns,
    apiConfig,
    closeMatching,
    matchType,
    note,
    payload,
    previewRule,
    priority,
    queryClient,
    slot,
    submitting,
  ]);

  return {
    meta,
    loadingMeta,
    submitting,
    error,
    suggestions,
    matchType,
    selectMatchType,
    payload,
    setPayload,
    target,
    setTarget,
    slot,
    setSlot,
    priority,
    setPriority,
    note,
    setNote,
    noResolve,
    setNoResolve,
    closeMatching,
    setCloseMatching,
    previewRule,
    submit,
  };
}
