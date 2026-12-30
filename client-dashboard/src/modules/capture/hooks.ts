import { useQueryClient } from '@tanstack/react-query';
import * as React from 'react';

import {
  CaInfo,
  CaptureApiError,
  CapturedExchange,
  CapturedFrame,
  CaptureStatus,
  CaptureSummary,
  clearCaptureRequests,
  connectCaptureWs,
  createMitmRule,
  CreateMitmRule,
  createRouteRule,
  CreateRouteRule,
  deleteMitmRule,
  deleteRouteRule,
  downloadMitmCa,
  DynamicMitmHosts,
  DynamicMitmRule,
  DynamicRouteRule,
  fetchCaptureRequestDetail,
  fetchCaptureRequestFrames,
  fetchCaptureRequests,
  fetchCaptureStatus,
  fetchMitmCaInfo,
  fetchMitmHosts,
  fetchMitmRules,
  fetchRouteRules,
  isCaptureUnsupportedError,
  MitmHostsView,
  patchCaptureStatus,
  putMitmHosts,
  regenerateMitmCa,
  updateMitmRule,
  UpdateMitmRule,
  updateRouteRule,
  UpdateRouteRule,
} from '~/api/capture';
import { t } from '~/misc/i18n';
import { RULES_QUERY_KEY } from '~/modules/rules/hooks';
import { toast } from '~/store/toast';
import { ClashAPIConfig } from '~/types';

import {
  CaptureProtocolFilter,
  CLIENT_MAX_ENTRIES,
  DEFAULT_MAX_ENTRIES,
  filterCaptureSummaries,
  MAX_INMEM_FRAMES_UI,
  mergeCaptureList,
} from './utils';

type FrameListener = (exchangeId: number, frame: CapturedFrame) => void;

export function useCaptureController(apiConfig: ClashAPIConfig) {
  const [status, setStatus] = React.useState<CaptureStatus | null>(null);
  const [caInfo, setCaInfo] = React.useState<CaInfo | null>(null);
  const [requests, setRequests] = React.useState<CaptureSummary[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadingOlder, setLoadingOlder] = React.useState(false);
  const [hasMoreOlder, setHasMoreOlder] = React.useState(true);
  const [unsupported, setUnsupported] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);

  const [wsConnected, setWsConnected] = React.useState(false);
  const [updatingCapture, setUpdatingCapture] = React.useState(false);
  const [updatingMitm, setUpdatingMitm] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);
  const [downloadingCa, setDownloadingCa] = React.useState(false);
  const [regeneratingCa, setRegeneratingCa] = React.useState(false);

  const [protocol, setProtocol] = React.useState<CaptureProtocolFilter>('all');
  const [query, setQuery] = React.useState('');
  const [hostFilter, setHostFilter] = React.useState('');
  const [methodFilter, setMethodFilter] = React.useState('');
  const [statusFilter, setStatusFilter] = React.useState('');
  const [mitmOnly, setMitmOnly] = React.useState(false);
  const [rewrittenOnly, setRewrittenOnly] = React.useState(false);

  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [detail, setDetail] = React.useState<CapturedExchange | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);
  const [detailError, setDetailError] = React.useState<string | null>(null);

  const mountedRef = React.useRef(true);
  const activeConfigRef = React.useRef(apiConfig);
  activeConfigRef.current = apiConfig;

  const statusRef = React.useRef<CaptureStatus | null>(null);
  statusRef.current = status;

  const selectedIdRef = React.useRef<number | null>(null);
  selectedIdRef.current = selectedId;

  const frameListenersRef = React.useRef<Set<FrameListener>>(new Set());

  const loadAbortRef = React.useRef<AbortController | null>(null);
  const seenIdsRef = React.useRef<Set<number>>(new Set());
  const clientCapRef = React.useRef(DEFAULT_MAX_ENTRIES);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      loadAbortRef.current?.abort();
      loadAbortRef.current = null;
    };
  }, []);

  React.useEffect(() => {
    if (status?.max_entries && status.max_entries > 0) {
      clientCapRef.current = Math.min(status.max_entries, CLIENT_MAX_ENTRIES);
    }
  }, [status?.max_entries]);

  const subscribeFrames = React.useCallback((listener: FrameListener) => {
    frameListenersRef.current.add(listener);
    return () => {
      frameListenersRef.current.delete(listener);
    };
  }, []);

  const refreshStatusOnly = React.useCallback(async () => {
    try {
      const [nextStatus, nextCa] = await Promise.all([
        fetchCaptureStatus(apiConfig),
        fetchMitmCaInfo(apiConfig).catch(() => null),
      ]);
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      setStatus(nextStatus);
      if (nextCa) setCaInfo(nextCa);
    } catch {
      // ignore background status refresh error
    }
  }, [apiConfig]);

  const loadInitial = React.useCallback(async () => {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const { signal } = controller;

    setLoading(true);
    setLoadError(null);
    try {
      const [nextStatus, nextCa] = await Promise.all([
        fetchCaptureStatus(apiConfig, signal),
        fetchMitmCaInfo(apiConfig, signal).catch(() => null),
      ]);
      if (signal.aborted) return;

      const serverCap = nextStatus.max_entries > 0 ? nextStatus.max_entries : DEFAULT_MAX_ENTRIES;
      const clientCap = Math.min(serverCap, CLIENT_MAX_ENTRIES);
      clientCapRef.current = clientCap;

      const listRes = await fetchCaptureRequests(
        apiConfig,
        { limit: Math.min(200, clientCap) },
        signal,
      );
      if (signal.aborted) return;

      const fetched = listRes.requests ?? [];
      const merged = mergeCaptureList([], fetched, clientCap);
      seenIdsRef.current = new Set(merged.map((entry) => entry.id));
      setUnsupported(false);
      setStatus(nextStatus);
      setCaInfo(nextCa);
      setRequests(merged);
      setHasMoreOlder(fetched.length >= Math.min(200, clientCap));
    } catch (err) {
      if (signal.aborted) return;
      if (isCaptureUnsupportedError(err)) {
        seenIdsRef.current.clear();
        setUnsupported(true);
        setStatus(null);
        setCaInfo(null);
        setRequests([]);
      } else {
        const message = err instanceof Error ? err.message : String(err);
        setLoadError(message);
        if (statusRef.current !== null) {
          toast('error', `${t('capture_load_error')}: ${message}`);
        }
      }
    } finally {
      if (!signal.aborted && loadAbortRef.current === controller) {
        setLoading(false);
      }
    }
  }, [apiConfig]);

  React.useEffect(() => {
    seenIdsRef.current.clear();
    setSelectedId(null);
    setDetail(null);
    setDetailError(null);
    setUnsupported(false);
    setStatus(null);
    setCaInfo(null);
    setRequests([]);
    void loadInitial();
    return () => {
      loadAbortRef.current?.abort();
    };
  }, [loadInitial]);

  const loadOlder = React.useCallback(async () => {
    if (loadingOlder || requests.length === 0) return;
    const oldestId = requests[requests.length - 1]?.id;
    if (oldestId === undefined) return;

    setLoadingOlder(true);
    try {
      const parsedStatus = statusFilter.trim()
        ? Number.parseInt(statusFilter.trim(), 10)
        : Number.NaN;
      const res = await fetchCaptureRequests(apiConfig, {
        protocol: protocol === 'all' ? undefined : protocol,
        q: query.trim() || undefined,
        host: hostFilter.trim() || undefined,
        method: methodFilter.trim() || undefined,
        status: Number.isNaN(parsedStatus) ? undefined : parsedStatus,
        mitm: mitmOnly ? true : undefined,
        rewritten: rewrittenOnly ? true : undefined,
        before_id: oldestId,
        limit: 200,
      });
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      const incoming = res.requests ?? [];
      for (const item of incoming) {
        seenIdsRef.current.add(item.id);
      }
      setRequests((prev) => mergeCaptureList(prev, incoming, clientCapRef.current));
      setHasMoreOlder(incoming.length >= 200);
    } catch (err) {
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      const message = err instanceof Error ? err.message : String(err);
      toast('error', `${t('capture_load_error')}: ${message}`);
    } finally {
      if (mountedRef.current && activeConfigRef.current === apiConfig) {
        setLoadingOlder(false);
      }
    }
  }, [
    apiConfig,
    hostFilter,
    loadingOlder,
    methodFilter,
    mitmOnly,
    protocol,
    query,
    requests,
    rewrittenOnly,
    statusFilter,
  ]);

  // Connect live WebSocket stream when backend supports Capture API
  const wsReady = !unsupported && status !== null;
  React.useEffect(() => {
    if (!wsReady) {
      setWsConnected(false);
      return;
    }

    const disconnect = connectCaptureWs(apiConfig, {
      onOpen: () => setWsConnected(true),
      onClose: () => setWsConnected(false),
      onError: () => setWsConnected(false),
      onExchange: (item) => {
        const clientCap = clientCapRef.current;
        const isNew = !seenIdsRef.current.has(item.id);
        seenIdsRef.current.add(item.id);
        if (seenIdsRef.current.size > clientCap * 2) {
          const trimmed = Array.from(seenIdsRef.current).slice(-clientCap);
          seenIdsRef.current = new Set(trimmed);
        }

        setRequests((prev) => mergeCaptureList(prev, [item], clientCap));
        if (selectedIdRef.current === item.id) {
          setDetail((prev) =>
            prev
              ? {
                  ...prev,
                  protocol: item.protocol ?? prev.protocol,
                  duration_ms: item.duration_ms,
                  request_size: item.request_size,
                  response_size: item.response_size,
                  frame_count: item.frame_count ?? prev.frame_count,
                  metadata: item.metadata ?? prev.metadata,
                  error: item.error,
                }
              : prev,
          );
        }
        if (isNew) {
          setStatus((prevStatus) => {
            if (!prevStatus) return prevStatus;
            const serverCap =
              prevStatus.max_entries > 0 ? prevStatus.max_entries : DEFAULT_MAX_ENTRIES;
            const nextCount = Math.min(prevStatus.captured_count + 1, serverCap);
            return { ...prevStatus, captured_count: nextCount };
          });
        }
      },
      onFrame: (exchangeId, frame) => {
        setRequests((prev) => {
          const idx = prev.findIndex((r) => r.id === exchangeId);
          if (idx === -1) return prev;
          const target = prev[idx];
          const nextCount = Math.max((target.frame_count ?? 0) + 1, frame.seq);
          if (target.frame_count === nextCount) return prev;
          const copy = prev.slice();
          copy[idx] = { ...target, frame_count: nextCount };
          return copy;
        });

        if (selectedIdRef.current === exchangeId) {
          setDetail((prev) =>
            prev
              ? {
                  ...prev,
                  frame_count: Math.max((prev.frame_count ?? 0) + 1, frame.seq),
                }
              : prev,
          );
        }

        for (const listener of frameListenersRef.current) {
          listener(exchangeId, frame);
        }
      },
    });

    return () => {
      setWsConnected(false);
      disconnect();
    };
  }, [apiConfig, wsReady]);

  // Fetch full exchange details whenever selectedId changes
  React.useEffect(() => {
    if (selectedId === null) {
      setDetail(null);
      setDetailError(null);
      setLoadingDetail(false);
      return;
    }

    const controller = new AbortController();
    setLoadingDetail(true);
    setDetailError(null);

    fetchCaptureRequestDetail(apiConfig, selectedId, controller.signal)
      .then((exchange) => {
        if (controller.signal.aborted) return;
        setDetail(exchange);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof CaptureApiError && err.status === 404
            ? t('capture_detail_evicted')
            : err instanceof Error
              ? err.message
              : String(err);
        setDetail(null);
        setDetailError(message);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingDetail(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, [apiConfig, selectedId]);

  const toggleCapture = React.useCallback(
    async (enabled: boolean) => {
      setUpdatingCapture(true);
      try {
        const updated = await patchCaptureStatus(apiConfig, { capture_enabled: enabled });
        if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
        setStatus(updated);
      } catch (err) {
        if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
        const message = err instanceof Error ? err.message : String(err);
        toast('error', t('capture_toggle_failed', { message }));
      } finally {
        if (mountedRef.current && activeConfigRef.current === apiConfig) {
          setUpdatingCapture(false);
        }
      }
    },
    [apiConfig],
  );

  const toggleMitm = React.useCallback(
    async (enabled: boolean) => {
      setUpdatingMitm(true);
      try {
        const updated = await patchCaptureStatus(apiConfig, { mitm_enabled: enabled });
        if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
        setStatus(updated);
        if (enabled) {
          fetchMitmCaInfo(apiConfig)
            .then((info) => {
              if (mountedRef.current && activeConfigRef.current === apiConfig) {
                setCaInfo(info);
              }
            })
            .catch(() => {});
        }
      } catch (err) {
        if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
        const message = err instanceof Error ? err.message : String(err);
        toast('error', t('capture_toggle_failed', { message }));
      } finally {
        if (mountedRef.current && activeConfigRef.current === apiConfig) {
          setUpdatingMitm(false);
        }
      }
    },
    [apiConfig],
  );

  const handleClear = React.useCallback(async () => {
    setClearing(true);
    try {
      await clearCaptureRequests(apiConfig);
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      seenIdsRef.current.clear();
      setRequests([]);
      setSelectedId(null);
      setDetail(null);
      setDetailError(null);
      setHasMoreOlder(false);
      setStatus((prev) => (prev ? { ...prev, captured_count: 0 } : prev));
    } catch (err) {
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      const message = err instanceof Error ? err.message : String(err);
      toast('error', t('capture_clear_failed', { message }));
    } finally {
      if (mountedRef.current && activeConfigRef.current === apiConfig) {
        setClearing(false);
      }
    }
  }, [apiConfig]);

  const handleDownloadCa = React.useCallback(async () => {
    setDownloadingCa(true);
    try {
      await downloadMitmCa(apiConfig);
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      toast('success', t('capture_ca_download_success'));
      await refreshStatusOnly();
    } catch (err) {
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      const message = err instanceof Error ? err.message : String(err);
      toast('error', t('capture_ca_download_failed', { message }));
    } finally {
      if (mountedRef.current && activeConfigRef.current === apiConfig) {
        setDownloadingCa(false);
      }
    }
  }, [apiConfig, refreshStatusOnly]);

  const handleRegenerateCa = React.useCallback(async () => {
    setRegeneratingCa(true);
    try {
      const nextCa = await regenerateMitmCa(apiConfig);
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      setCaInfo(nextCa);
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              ca_ready: nextCa.ready,
              ca_fingerprint: nextCa.fingerprint,
              ca_source: nextCa.source,
            }
          : prev,
      );
      toast('success', t('capture_ca_regenerate_success'));
    } catch (err) {
      if (!mountedRef.current || activeConfigRef.current !== apiConfig) return;
      const message = err instanceof Error ? err.message : String(err);
      toast('error', t('capture_ca_regenerate_failed', { message }));
    } finally {
      if (mountedRef.current && activeConfigRef.current === apiConfig) {
        setRegeneratingCa(false);
      }
    }
  }, [apiConfig]);

  const refresh = React.useCallback(() => {
    void loadInitial();
  }, [loadInitial]);

  const filteredRequests = React.useMemo(
    () =>
      filterCaptureSummaries(requests, {
        protocol,
        query,
        host: hostFilter,
        method: methodFilter,
        status: statusFilter,
        mitmOnly,
        rewrittenOnly,
      }),
    [requests, protocol, query, hostFilter, methodFilter, statusFilter, mitmOnly, rewrittenOnly],
  );

  return {
    status,
    caInfo,
    requests,
    filteredRequests,
    loading,
    loadingOlder,
    hasMoreOlder,
    unsupported,
    loadError,
    wsConnected,
    updatingCapture,
    updatingMitm,
    clearing,
    downloadingCa,
    regeneratingCa,
    protocol,
    setProtocol,
    query,
    setQuery,
    hostFilter,
    setHostFilter,
    methodFilter,
    setMethodFilter,
    statusFilter,
    setStatusFilter,
    mitmOnly,
    setMitmOnly,
    rewrittenOnly,
    setRewrittenOnly,
    selectedId,
    selectRequest: setSelectedId,
    detail,
    loadingDetail,
    detailError,
    subscribeFrames,
    toggleCapture,
    toggleMitm,
    handleClear,
    handleDownloadCa,
    handleRegenerateCa,
    loadOlder,
    refresh,
    refreshStatusOnly,
  };
}

export function useExchangeFrames(
  apiConfig: ClashAPIConfig,
  exchangeId: number | null,
  active: boolean,
  subscribeFrames: (listener: FrameListener) => () => void,
) {
  const [frames, setFrames] = React.useState<CapturedFrame[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const exchangeIdRef = React.useRef<number | null>(exchangeId);
  exchangeIdRef.current = exchangeId;

  React.useEffect(() => {
    if (!active || exchangeId === null) {
      setFrames([]);
      setTotal(0);
      setError(null);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setError(null);

    fetchCaptureRequestFrames(apiConfig, exchangeId, { offset: 0, limit: 100 }, controller.signal)
      .then((page) => {
        if (controller.signal.aborted) return;
        setFrames(page.frames ?? []);
        setTotal(page.total ?? page.frames?.length ?? 0);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, [apiConfig, exchangeId, active]);

  React.useEffect(() => {
    if (!active || exchangeId === null) return;
    return subscribeFrames((incomingExchangeId, frame) => {
      if (incomingExchangeId !== exchangeIdRef.current) return;
      setFrames((prev) => {
        if (prev.some((f) => f.seq === frame.seq)) return prev;
        if (prev.length >= MAX_INMEM_FRAMES_UI) return prev;
        return [...prev, frame];
      });
      setTotal((prev) => Math.max(prev + 1, frame.seq));
    });
  }, [active, exchangeId, subscribeFrames]);

  const loadMore = React.useCallback(async () => {
    if (loadingMore || exchangeId === null || frames.length >= total) return;
    setLoadingMore(true);
    try {
      const page = await fetchCaptureRequestFrames(apiConfig, exchangeId, {
        offset: frames.length,
        limit: 100,
      });
      if (exchangeIdRef.current !== exchangeId) return;
      setFrames((prev) => {
        const seen = new Set(prev.map((f) => f.seq));
        const merged = [...prev];
        for (const f of page.frames ?? []) {
          if (!seen.has(f.seq) && merged.length < MAX_INMEM_FRAMES_UI) {
            seen.add(f.seq);
            merged.push(f);
          }
        }
        return merged;
      });
      setTotal(page.total);
    } catch (err) {
      if (exchangeIdRef.current !== exchangeId) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (exchangeIdRef.current === exchangeId) {
        setLoadingMore(false);
      }
    }
  }, [apiConfig, exchangeId, frames.length, loadingMore, total]);

  return {
    frames,
    total,
    loading,
    loadingMore,
    hasMore: frames.length < total && frames.length < MAX_INMEM_FRAMES_UI,
    error,
    loadMore,
  };
}

export function useMitmRulesController(
  apiConfig: ClashAPIConfig,
  active: boolean,
  onMutated?: () => void,
) {
  const [hostsView, setHostsView] = React.useState<MitmHostsView | null>(null);
  const [rules, setRules] = React.useState<DynamicMitmRule[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [unsupported, setUnsupported] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [savingHosts, setSavingHosts] = React.useState(false);
  const [mutatingRule, setMutatingRule] = React.useState(false);

  const load = React.useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [hosts, rulesRes] = await Promise.all([
          fetchMitmHosts(apiConfig, signal),
          fetchMitmRules(apiConfig, signal),
        ]);
        if (signal?.aborted) return;
        setUnsupported(false);
        setHostsView(hosts);
        setRules(rulesRes.rules ?? []);
      } catch (err) {
        if (signal?.aborted) return;
        if (isCaptureUnsupportedError(err)) {
          setUnsupported(true);
        } else {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [apiConfig],
  );

  React.useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [active, load]);

  const saveHosts = React.useCallback(
    async (body: DynamicMitmHosts) => {
      setSavingHosts(true);
      setError(null);
      try {
        const updated = await putMitmHosts(apiConfig, body);
        setHostsView(updated);
        toast('success', t('mitm_hosts_saved'));
        onMutated?.();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        toast('error', t('mitm_hosts_save_failed', { message }));
        return false;
      } finally {
        setSavingHosts(false);
      }
    },
    [apiConfig, onMutated],
  );

  const addRule = React.useCallback(
    async (body: CreateMitmRule) => {
      setMutatingRule(true);
      setError(null);
      try {
        const created = await createMitmRule(apiConfig, body);
        setRules((prev) =>
          [...prev, created].sort((a, b) => a.priority - b.priority || a.id - b.id),
        );
        toast('success', t('mitm_rules_created'));
        onMutated?.();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        return false;
      } finally {
        setMutatingRule(false);
      }
    },
    [apiConfig, onMutated],
  );

  const editRule = React.useCallback(
    async (id: number, body: UpdateMitmRule) => {
      setMutatingRule(true);
      setError(null);
      try {
        const updated = await updateMitmRule(apiConfig, id, body);
        setRules((prev) =>
          prev
            .map((r) => (r.id === id ? updated : r))
            .sort((a, b) => a.priority - b.priority || a.id - b.id),
        );
        toast('success', t('mitm_rules_updated'));
        onMutated?.();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        return false;
      } finally {
        setMutatingRule(false);
      }
    },
    [apiConfig, onMutated],
  );

  const removeRule = React.useCallback(
    async (id: number) => {
      setMutatingRule(true);
      setError(null);
      try {
        await deleteMitmRule(apiConfig, id);
        setRules((prev) => prev.filter((r) => r.id !== id));
        toast('success', t('mitm_rules_deleted'));
        onMutated?.();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        return false;
      } finally {
        setMutatingRule(false);
      }
    },
    [apiConfig, onMutated],
  );

  return {
    hostsView,
    rules,
    loading,
    unsupported,
    error,
    savingHosts,
    mutatingRule,
    reload: () => void load(),
    saveHosts,
    addRule,
    editRule,
    removeRule,
  };
}

export function useRouteRulesController(apiConfig: ClashAPIConfig, active: boolean) {
  const queryClient = useQueryClient();
  const [slots, setSlots] = React.useState<string[]>(['default', 'bottom']);
  const [rules, setRules] = React.useState<DynamicRouteRule[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [unsupported, setUnsupported] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [mutating, setMutating] = React.useState(false);

  const invalidateCompiledRules = React.useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: [RULES_QUERY_KEY, apiConfig] });
  }, [apiConfig, queryClient]);

  const load = React.useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const view = await fetchRouteRules(apiConfig, signal);
        if (signal?.aborted) return;
        setUnsupported(false);
        setSlots(view.slots && view.slots.length > 0 ? view.slots : ['default', 'bottom']);
        setRules(view.rules ?? []);
      } catch (err) {
        if (signal?.aborted) return;
        if (isCaptureUnsupportedError(err)) {
          setUnsupported(true);
        } else {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [apiConfig],
  );

  React.useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [active, load]);

  const addRule = React.useCallback(
    async (body: CreateRouteRule) => {
      setMutating(true);
      setError(null);
      try {
        const created = await createRouteRule(apiConfig, body);
        setRules((prev) =>
          [...prev, created].sort(
            (a, b) => a.slot.localeCompare(b.slot) || a.priority - b.priority || a.id - b.id,
          ),
        );
        toast('success', t('route_rules_created'));
        invalidateCompiledRules();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        return false;
      } finally {
        setMutating(false);
      }
    },
    [apiConfig, invalidateCompiledRules],
  );

  const editRule = React.useCallback(
    async (id: number, body: UpdateRouteRule) => {
      setMutating(true);
      setError(null);
      try {
        const updated = await updateRouteRule(apiConfig, id, body);
        setRules((prev) =>
          prev
            .map((r) => (r.id === id ? updated : r))
            .sort((a, b) => a.slot.localeCompare(b.slot) || a.priority - b.priority || a.id - b.id),
        );
        toast('success', t('route_rules_updated'));
        invalidateCompiledRules();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        return false;
      } finally {
        setMutating(false);
      }
    },
    [apiConfig, invalidateCompiledRules],
  );

  const removeRule = React.useCallback(
    async (id: number) => {
      setMutating(true);
      setError(null);
      try {
        await deleteRouteRule(apiConfig, id);
        setRules((prev) => prev.filter((r) => r.id !== id));
        toast('success', t('route_rules_deleted'));
        invalidateCompiledRules();
        return true;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setError(message);
        return false;
      } finally {
        setMutating(false);
      }
    },
    [apiConfig, invalidateCompiledRules],
  );

  return {
    slots,
    rules,
    loading,
    unsupported,
    error,
    mutating,
    reload: () => void load(),
    addRule,
    editRule,
    removeRule,
  };
}
