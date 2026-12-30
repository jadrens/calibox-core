import { useQueryClient, useSuspenseQuery } from '@tanstack/react-query';
import * as React from 'react';

import {
  clearConfigOverrides,
  deleteConfigOverride,
  fetchConfigOverrides,
  queryDNS,
  updateConfigs as updateConfigsApi,
  type DnsQueryResponse,
  type RuntimeOverrideItem,
  type RuntimeOverridesResponse,
} from '~/api/configs';
import { fetchVersion, requestVersion } from '~/api/version';
import { t } from '~/misc/i18n';
import { readErrorMessage } from '~/misc/request-helper';
import { DIALERS_QUERY_KEY } from '~/modules/dialers/hooks';
import { PROXIES_QUERY_KEY } from '~/modules/proxies/hooks';
import { RULES_QUERY_KEY } from '~/modules/rules/hooks';
import { USERS_QUERY_KEY } from '~/modules/users/hooks';
import {
  fetchConfigs,
  flushDNSCache,
  flushFakeIPPool,
  reloadConfigFile,
  restartCore,
  updateConfigs,
  updateDnsConfig,
  updateStatsConfig,
  updateTunConfig,
  updateTunFields,
  upgradeCore,
  upgradeGeo,
  upgradeUI,
} from '~/store/configs';
import { openModal } from '~/store/modals';
import { toast } from '~/store/toast';
import {
  CaliboxDnsPatch,
  CaliboxStatsConfig,
  ClashGeneralConfig,
  ClashTunConfig,
  DispatchFn,
} from '~/store/types';
import { unregisterAndReload } from '~/swRegistration';
import { ClashAPIConfig } from '~/types';

const { useCallback, useEffect, useMemo, useRef, useState } = React;

const UI_RELOAD_DELAY_MS = 1500;
const CORE_POLL_INTERVAL_MS = 1000;
const CORE_POLL_ATTEMPTS = 20;

async function waitForCore(apiConfig: ClashAPIConfig) {
  for (let i = 0; i < CORE_POLL_ATTEMPTS; i++) {
    await new Promise((resolve) => setTimeout(resolve, CORE_POLL_INTERVAL_MS));
    try {
      if ((await requestVersion(apiConfig)).ok) return true;
    } catch {
      // waiting for core to come back
    }
  }
  return false;
}

const MANAGEMENT_ACTIONS = {
  reload: {
    run: reloadConfigFile,
    successKey: 'reload_config_file_success',
    failedKey: 'reload_config_file_failed',
    refresh: 'now',
  },
  upgradeGeo: {
    run: upgradeGeo,
    successKey: 'upgrade_geo_success',
    failedKey: 'upgrade_geo_failed',
    refresh: 'now',
  },
  flushFakeIP: {
    run: flushFakeIPPool,
    successKey: 'flush_fake_ip_pool_success',
    failedKey: 'flush_fake_ip_pool_failed',
    refresh: null,
  },
  flushDNS: {
    run: flushDNSCache,
    successKey: 'flush_dns_cache_success',
    failedKey: 'flush_dns_cache_failed',
    refresh: null,
  },
  restart: {
    run: restartCore,
    successKey: 'restart_core_success',
    failedKey: 'restart_core_failed',
    refresh: 'restart',
  },
} as const;

export type ManagementAction = keyof typeof MANAGEMENT_ACTIONS;

function useConfigVersionQuery(apiConfig: ClashAPIConfig) {
  return useSuspenseQuery({
    queryKey: ['/version', apiConfig],
    queryFn: () => fetchVersion('/version', apiConfig),
  });
}

export function useConfigState(configs: ClashGeneralConfig) {
  const [configState, setConfigStateInternal] = useState(configs);
  const refConfigs = useRef(configs);

  useEffect(() => {
    if (refConfigs.current !== configs) {
      setConfigStateInternal(configs);
    }
    refConfigs.current = configs;
  }, [configs]);

  const setConfigState = useCallback((name: string, value: unknown) => {
    setConfigStateInternal((prev) => ({ ...prev, [name]: value }));
  }, []);

  return { configState, setConfigState };
}

export function useConfigPage({
  apiConfig,
  configs,
  dispatch,
}: {
  apiConfig: ClashAPIConfig;
  configs: ClashGeneralConfig;
  dispatch: DispatchFn;
}) {
  const [overridesData, setOverridesData] = useState<RuntimeOverridesResponse | null>(null);
  const [isMutatingOverrides, setIsMutatingOverrides] = useState(false);

  const refreshOverrides = useCallback(async () => {
    const snap = await fetchConfigOverrides(apiConfig);
    setOverridesData(snap);
  }, [apiConfig]);

  useEffect(() => {
    dispatch(fetchConfigs(apiConfig));
    void refreshOverrides();
  }, [apiConfig, dispatch, refreshOverrides]);

  const { configState, setConfigState } = useConfigState(configs);
  const versionQuery = useConfigVersionQuery(apiConfig);

  const overriddenMap = useMemo(() => {
    const map = new Map<string, RuntimeOverrideItem>();
    for (const item of overridesData?.items ?? []) {
      map.set(item.key, item);
    }
    return map;
  }, [overridesData]);

  const openAPIConfigModal = useCallback(() => {
    dispatch(openModal('apiConfig'));
  }, [dispatch]);

  const handlePatchConfig = useCallback(
    ({ name, value }: { name: string; value: unknown }) => {
      switch (name) {
        case 'mode':
        case 'log-level':
        case 'find-process':
        case 'sniffing':
        case 'unified-delay':
        case 'allow-lan':
          setConfigState(name, value);
          void Promise.resolve(dispatch(updateConfigs(apiConfig, { [name]: value }))).then(() =>
            refreshOverrides(),
          );
          break;
        default:
          return;
      }
    },
    [apiConfig, dispatch, refreshOverrides, setConfigState],
  );

  const handlePatchStats = useCallback(
    (key: keyof CaliboxStatsConfig, value: boolean) => {
      const prevStats = configState.stats ?? {
        persist: false,
        history: false,
        users: false,
        connections: true,
        apps: true,
      };
      setConfigState('stats', { ...prevStats, [key]: value });
      void Promise.resolve(dispatch(updateStatsConfig(apiConfig, { [key]: value }))).then(() =>
        refreshOverrides(),
      );
    },
    [apiConfig, configState.stats, dispatch, refreshOverrides, setConfigState],
  );

  const queryClient = useQueryClient();

  const invalidateCoreQueries = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: [PROXIES_QUERY_KEY, apiConfig] });
    queryClient.invalidateQueries({ queryKey: [DIALERS_QUERY_KEY, apiConfig] });
    queryClient.invalidateQueries({ queryKey: [RULES_QUERY_KEY, apiConfig] });
    queryClient.invalidateQueries({ queryKey: [USERS_QUERY_KEY, apiConfig] });
    queryClient.invalidateQueries({ queryKey: ['/version', apiConfig] });
  }, [apiConfig, queryClient]);

  const handleTogglePersistConfig = useCallback(
    async (enabled: boolean) => {
      if (isMutatingOverrides) return;
      const prev = Boolean(overridesData?.persist_enabled ?? configState['persist-runtime-config']);
      setIsMutatingOverrides(true);
      setConfigState('persist-runtime-config', enabled);
      setOverridesData((curr) => (curr ? { ...curr, persist_enabled: enabled } : curr));
      try {
        const res = await updateConfigsApi(apiConfig, { 'persist-runtime-config': enabled });
        if (!res.ok) {
          const msg = await readErrorMessage(res);
          setConfigState('persist-runtime-config', prev);
          toast('error', t('persist_action_failed', { message: msg }));
        } else {
          toast('success', t(enabled ? 'persist_enabled_toast' : 'persist_disabled_toast'));
        }
      } catch (err) {
        setConfigState('persist-runtime-config', prev);
        toast(
          'error',
          t('persist_action_failed', {
            message: err instanceof Error ? err.message : String(err),
          }),
        );
      } finally {
        dispatch(fetchConfigs(apiConfig));
        await refreshOverrides();
        setIsMutatingOverrides(false);
      }
    },
    [
      apiConfig,
      configState,
      dispatch,
      isMutatingOverrides,
      overridesData?.persist_enabled,
      refreshOverrides,
      setConfigState,
    ],
  );

  const handleResetOverride = useCallback(
    async (key: string) => {
      if (isMutatingOverrides) return;
      setIsMutatingOverrides(true);
      try {
        const res = await deleteConfigOverride(apiConfig, key);
        if (!res.ok) {
          const msg = await readErrorMessage(res);
          toast('error', t('persist_action_failed', { message: msg }));
        } else {
          const payload = (await res.json()) as RuntimeOverridesResponse;
          setOverridesData(payload);
          toast('success', t('persist_reset_one_toast', { key }));
          dispatch(fetchConfigs(apiConfig));
          invalidateCoreQueries();
        }
      } catch (err) {
        toast(
          'error',
          t('persist_action_failed', {
            message: err instanceof Error ? err.message : String(err),
          }),
        );
      } finally {
        setIsMutatingOverrides(false);
      }
    },
    [apiConfig, dispatch, invalidateCoreQueries, isMutatingOverrides],
  );

  const handleClearOverrides = useCallback(async () => {
    if (isMutatingOverrides) return;
    setIsMutatingOverrides(true);
    try {
      const res = await clearConfigOverrides(apiConfig);
      if (!res.ok) {
        const msg = await readErrorMessage(res);
        toast('error', t('persist_action_failed', { message: msg }));
      } else {
        const payload = (await res.json()) as RuntimeOverridesResponse;
        setOverridesData(payload);
        toast('success', t('persist_clear_all_toast'));
        dispatch(fetchConfigs(apiConfig));
        invalidateCoreQueries();
      }
    } catch (err) {
      toast(
        'error',
        t('persist_action_failed', {
          message: err instanceof Error ? err.message : String(err),
        }),
      );
    } finally {
      setIsMutatingOverrides(false);
    }
  }, [apiConfig, dispatch, invalidateCoreQueries, isMutatingOverrides]);

  const [isTogglingTun, setIsTogglingTun] = useState(false);

  const handleToggleTun = useCallback(
    async (enable: boolean) => {
      if (isTogglingTun) return;
      const prevTun = configState.tun;
      setIsTogglingTun(true);
      setConfigState('tun', { ...prevTun, enable });
      try {
        const result = await dispatch(updateTunConfig(apiConfig, enable));
        if (result.ok) {
          invalidateCoreQueries();
          void refreshOverrides();
        } else {
          setConfigState('tun', prevTun);
          const msg =
            result.status === 501
              ? t('action_not_configured')
              : (result.message ?? 'Unknown error');
          toast('error', t('tun_toggle_failed', { message: msg }));
        }
      } finally {
        setIsTogglingTun(false);
      }
    },
    [
      apiConfig,
      configState.tun,
      dispatch,
      invalidateCoreQueries,
      isTogglingTun,
      refreshOverrides,
      setConfigState,
    ],
  );

  const [isPatchingTun, setIsPatchingTun] = useState(false);

  const handlePatchTun = useCallback(
    async (patch: Partial<ClashTunConfig>) => {
      if (isPatchingTun || isTogglingTun) return false;
      const prevTun = configState.tun ?? { enable: false };
      setIsPatchingTun(true);
      setConfigState('tun', {
        ...prevTun,
        ...patch,
        linux: patch.linux ? { ...prevTun.linux, ...patch.linux } : prevTun.linux,
      });
      try {
        const result = await dispatch(updateTunFields(apiConfig, patch));
        if (result.ok) {
          toast('success', t('tun_config_saved'));
          invalidateCoreQueries();
          void refreshOverrides();
          return true;
        }
        setConfigState('tun', prevTun);
        const msg =
          result.status === 501 ? t('action_not_configured') : (result.message ?? 'Unknown error');
        toast('error', t('tun_config_failed', { message: msg }));
        return false;
      } finally {
        setIsPatchingTun(false);
      }
    },
    [
      apiConfig,
      configState.tun,
      dispatch,
      invalidateCoreQueries,
      isPatchingTun,
      isTogglingTun,
      refreshOverrides,
      setConfigState,
    ],
  );

  const [isPatchingDns, setIsPatchingDns] = useState(false);

  const handlePatchDns = useCallback(
    async (patch: CaliboxDnsPatch) => {
      if (isPatchingDns) return false;
      const prevDns = configState.dns;
      setIsPatchingDns(true);
      setConfigState('dns', {
        ...prevDns,
        ...patch,
        cache: patch.cache ? { ...prevDns?.cache, ...patch.cache } : prevDns?.cache,
        'fake-ip': patch['fake-ip']
          ? { ...prevDns?.['fake-ip'], ...patch['fake-ip'] }
          : prevDns?.['fake-ip'],
      });
      try {
        const result = await dispatch(updateDnsConfig(apiConfig, patch));
        if (result.ok) {
          toast('success', t('dns_config_saved'));
          void refreshOverrides();
          return true;
        }
        setConfigState('dns', prevDns);
        const msg =
          result.status === 501 ? t('action_not_configured') : (result.message ?? 'Unknown error');
        toast('error', t('dns_config_failed', { message: msg }));
        return false;
      } finally {
        setIsPatchingDns(false);
      }
    },
    [apiConfig, configState.dns, dispatch, isPatchingDns, refreshOverrides, setConfigState],
  );

  const refreshAfterRestart = useCallback(async () => {
    if (!(await waitForCore(apiConfig))) return;
    dispatch(fetchConfigs(apiConfig));
    invalidateCoreQueries();
    void refreshOverrides();
  }, [apiConfig, dispatch, invalidateCoreQueries, refreshOverrides]);

  const [runningAction, setRunningAction] = useState<ManagementAction | null>(null);

  const handleManagementAction = useCallback(
    async (action: ManagementAction) => {
      if (runningAction !== null) return;
      const { run, successKey, failedKey, refresh } = MANAGEMENT_ACTIONS[action];
      setRunningAction(action);
      const result = await dispatch(run(apiConfig));
      setRunningAction(null);
      if (result.ok) {
        toast('success', t(successKey));
        if (refresh === 'now') {
          invalidateCoreQueries();
          void refreshOverrides();
        }
        if (refresh === 'restart') refreshAfterRestart();
      } else {
        const msg =
          result.status === 501 ? t('action_not_configured') : (result.message ?? 'Unknown error');
        toast('error', t(failedKey, { message: msg }));
      }
    },
    [
      apiConfig,
      dispatch,
      invalidateCoreQueries,
      refreshAfterRestart,
      refreshOverrides,
      runningAction,
    ],
  );

  const [isUpgradingCore, setIsUpgradingCore] = useState(false);

  const handleUpgradeCore = useCallback(async () => {
    if (isUpgradingCore) return;
    setIsUpgradingCore(true);
    const result = await dispatch(upgradeCore(apiConfig));
    setIsUpgradingCore(false);
    if (result.ok) {
      toast('success', t('upgrade_core_success'));
      refreshAfterRestart();
    } else {
      const msg =
        result.status === 501 ? t('action_not_configured') : (result.message ?? 'Unknown error');
      toast('error', t('upgrade_core_failed', { message: msg }));
    }
  }, [apiConfig, dispatch, isUpgradingCore, refreshAfterRestart]);

  const [isUpgradingUI, setIsUpgradingUI] = useState(false);

  const handleUpgradeUI = useCallback(async () => {
    if (isUpgradingUI) return;
    setIsUpgradingUI(true);
    const result = await dispatch(upgradeUI(apiConfig));
    setIsUpgradingUI(false);
    if (result.ok) {
      toast('success', t('upgrade_ui_success'));
      setTimeout(unregisterAndReload, UI_RELOAD_DELAY_MS);
    } else {
      const msg =
        result.status === 501 ? t('action_not_configured') : (result.message ?? 'Unknown error');
      toast('error', t('upgrade_ui_failed', { message: msg }));
    }
  }, [apiConfig, dispatch, isUpgradingUI]);

  // DNS debug query state
  const [dnsQueryName, setDnsQueryName] = useState('');
  const [dnsQueryType, setDnsQueryType] = useState('A');
  const [dnsQueryLoading, setDnsQueryLoading] = useState(false);
  const [dnsQueryResult, setDnsQueryResult] = useState<DnsQueryResponse | null>(null);
  const [dnsQueryError, setDnsQueryError] = useState<string | null>(null);

  const handleDnsQuery = useCallback(
    async (e?: React.FormEvent) => {
      if (e) e.preventDefault();
      const target = dnsQueryName.trim();
      if (!target || dnsQueryLoading) return;
      setDnsQueryLoading(true);
      setDnsQueryError(null);
      try {
        const res = await queryDNS(apiConfig, target, dnsQueryType);
        if (!res.ok) {
          setDnsQueryResult(null);
          setDnsQueryError(await readErrorMessage(res));
        } else {
          const data: DnsQueryResponse = await res.json();
          setDnsQueryResult(data);
        }
      } catch (err) {
        setDnsQueryResult(null);
        setDnsQueryError(err instanceof Error ? err.message : String(err));
      } finally {
        setDnsQueryLoading(false);
      }
    },
    [apiConfig, dnsQueryLoading, dnsQueryName, dnsQueryType],
  );

  return {
    configState,
    overridesData,
    overriddenMap,
    isMutatingOverrides,
    refreshOverrides,
    handleTogglePersistConfig,
    handleResetOverride,
    handleClearOverrides,
    openAPIConfigModal,
    handlePatchConfig,
    handlePatchStats,
    handleToggleTun,
    isTogglingTun,
    handlePatchTun,
    isPatchingTun,
    handlePatchDns,
    isPatchingDns,
    handleManagementAction,
    runningAction,
    handleUpgradeCore,
    isUpgradingCore,
    handleUpgradeUI,
    isUpgradingUI,
    versionQuery,
    dnsQueryName,
    setDnsQueryName,
    dnsQueryType,
    setDnsQueryType,
    dnsQueryLoading,
    dnsQueryResult,
    dnsQueryError,
    handleDnsQuery,
  };
}
