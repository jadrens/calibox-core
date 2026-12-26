import { readErrorMessage } from '~/misc/request-helper';
import {
  CaliboxDnsConfig,
  CaliboxDnsPatch,
  CaliboxStatsConfig,
  ClashGeneralConfig,
  ClashTunConfig,
  DispatchFn,
  GetStateFn,
  State,
  StateConfigs,
  TunPartial,
} from '~/store/types';
import { ClashAPIConfig } from '~/types';

import * as configsAPI from '../api/configs';

import { openModal } from './modals';
import { toast } from './toast';

export const getConfigs = (s: State) => s.configs.configs;
export const getHaveFetched = (s: State) => s.configs.haveFetchedConfig;
export const getLogLevel = (s: State) => s.configs.configs['log-level'] ?? 'info';

const STARTUP_TIMEOUT_MS = 2000;

export function fetchConfigs(apiConfig: ClashAPIConfig) {
  return async (dispatch: DispatchFn, getState: GetStateFn) => {
    let res: Response;
    const haveFetched = getHaveFetched(getState());
    const controller = new AbortController();
    const timeoutId = haveFetched ? null : setTimeout(() => controller.abort(), STARTUP_TIMEOUT_MS);
    try {
      res = await configsAPI.fetchConfigs(apiConfig, haveFetched ? undefined : controller.signal);
    } catch (err) {
      // TypeError and AbortError (includes timeout)
      dispatch(openModal('apiConfig'));
      return;
    } finally {
      if (timeoutId !== null) clearTimeout(timeoutId);
    }

    if (!res.ok) {
      console.log('Error fetch configs', res.statusText);
      dispatch(openModal('apiConfig'));
      return;
    }

    const payload = await res.json();

    dispatch('store/configs#fetchConfigs', (s) => {
      s.configs.configs = payload;
    });

    if (!getHaveFetched(getState())) {
      dispatch(markHaveFetchedConfig());
    }
  };
}

function markHaveFetchedConfig() {
  return (dispatch: DispatchFn) => {
    dispatch('store/configs#markHaveFetchedConfig', (s: State) => {
      s.configs.haveFetchedConfig = true;
    });
  };
}

export function updateConfigs(
  apiConfig: ClashAPIConfig,
  partialConfig: TunPartial<ClashGeneralConfig>,
) {
  return async (dispatch: DispatchFn) => {
    dispatch('storeConfigsOptimisticUpdateConfigs', (s) => {
      s.configs.configs = { ...s.configs.configs, ...partialConfig } as ClashGeneralConfig;
    });

    try {
      const res = await configsAPI.updateConfigs(apiConfig, partialConfig);
      if (!res.ok) {
        const message = await readErrorMessage(res);
        toast('error', message);
      }
    } catch (err) {
      toast('error', err instanceof Error ? err.message : String(err));
    } finally {
      dispatch(fetchConfigs(apiConfig));
    }
  };
}

export function updateStatsConfig(apiConfig: ClashAPIConfig, patch: Partial<CaliboxStatsConfig>) {
  return async (dispatch: DispatchFn) => {
    dispatch('storeConfigsOptimisticUpdateStats', (s) => {
      const prev = s.configs.configs.stats ?? {
        persist: false,
        history: false,
        users: false,
        connections: true,
        apps: true,
      };
      s.configs.configs = {
        ...s.configs.configs,
        stats: { ...prev, ...patch },
      };
    });

    try {
      const res = await configsAPI.updateConfigs(apiConfig, { stats: patch });
      if (!res.ok) {
        const message = await readErrorMessage(res);
        toast('error', message);
      }
    } catch (err) {
      toast('error', err instanceof Error ? err.message : String(err));
    } finally {
      dispatch(fetchConfigs(apiConfig));
    }
  };
}

const TUN_SETTLE_DELAY_MS = 220;
const TUN_POLL_INTERVAL_MS = 250;
const TUN_POLL_ATTEMPTS = 18;

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function updateTunConfig(apiConfig: ClashAPIConfig, enable: boolean) {
  return updateTunFields(apiConfig, { enable });
}

export function updateTunFields(apiConfig: ClashAPIConfig, patch: Partial<ClashTunConfig>) {
  return async (dispatch: DispatchFn, getState: GetStateFn): Promise<ActionResult> => {
    const previousTun = getConfigs(getState()).tun;
    dispatch('storeConfigsOptimisticUpdateTun', (s) => {
      const prev = s.configs.configs.tun ?? { enable: false };
      s.configs.configs = {
        ...s.configs.configs,
        tun: { ...prev, ...patch },
      };
    });

    const result = await toActionResult(
      configsAPI.updateConfigs(apiConfig, { tun: patch }),
      'Error update tun config',
    );

    if (!result.ok) {
      dispatch('storeConfigsRevertTun', (s) => {
        s.configs.configs = {
          ...s.configs.configs,
          tun: previousTun,
        };
      });
      return result;
    }

    // On Android non-root VPN mode, VpnCoreService swaps the VpnService TUN FD ~120ms after
    // HTTP 204 returns, briefly restarting the child core. Poll /configs silently without
    // triggering openModal('apiConfig') on transient restart errors.
    await sleep(TUN_SETTLE_DELAY_MS);
    let latestPayload: ClashGeneralConfig | null = null;
    for (let i = 0; i < TUN_POLL_ATTEMPTS; i++) {
      try {
        const res = await configsAPI.fetchConfigs(apiConfig);
        if (res.ok) {
          const payload = (await res.json()) as ClashGeneralConfig;
          latestPayload = payload;
          if (patch.enable === undefined || Boolean(payload?.tun?.enable) === patch.enable) {
            break;
          }
        }
      } catch {
        // Core is swapping its TUN FD or generation; keep polling quietly.
      }
      await sleep(TUN_POLL_INTERVAL_MS);
    }

    if (latestPayload) {
      const committed = latestPayload;
      dispatch('store/configs#fetchConfigs', (s) => {
        s.configs.configs = committed;
      });
    }
    return result;
  };
}

export function updateDnsConfig(apiConfig: ClashAPIConfig, patch: CaliboxDnsPatch) {
  return async (dispatch: DispatchFn, getState: GetStateFn): Promise<ActionResult> => {
    const previousDns = getConfigs(getState()).dns;
    dispatch('storeConfigsOptimisticUpdateDns', (s) => {
      const prev: CaliboxDnsConfig = s.configs.configs.dns ?? {};
      s.configs.configs = {
        ...s.configs.configs,
        dns: {
          ...prev,
          ...patch,
          cache: patch.cache ? { ...prev.cache, ...patch.cache } : prev.cache,
          'fake-ip': patch['fake-ip']
            ? { ...prev['fake-ip'], ...patch['fake-ip'] }
            : prev['fake-ip'],
        },
      };
    });

    const result = await toActionResult(
      configsAPI.updateConfigs(apiConfig, { dns: patch }),
      'Error update dns config',
    );

    if (!result.ok) {
      dispatch('storeConfigsRevertDns', (s) => {
        s.configs.configs = {
          ...s.configs.configs,
          dns: previousDns,
        };
      });
      return result;
    }

    await sleep(120);
    try {
      const res = await configsAPI.fetchConfigs(apiConfig);
      if (res.ok) {
        const committed = (await res.json()) as ClashGeneralConfig;
        dispatch('store/configs#fetchConfigs', (s) => {
          s.configs.configs = committed;
        });
      }
    } catch {
      // ignore transient reload poll
    }
    return result;
  };
}

export type ActionResult = { ok: boolean; status?: number; message?: string };

// 把管理类接口的响应收敛成 { ok, status, message }，交给调用方决定怎么提示
async function toActionResult(request: Promise<Response>, logLabel: string): Promise<ActionResult> {
  let res: Response;
  try {
    res = await request;
  } catch (err) {
    console.log(logLabel, err);
    return { ok: false, message: err instanceof Error ? err.message : String(err) };
  }
  if (!res.ok) {
    const message = await readErrorMessage(res);
    console.log(logLabel, message);
    return { ok: false, status: res.status, message };
  }
  return { ok: true, status: res.status };
}

export function reloadConfigFile(apiConfig: ClashAPIConfig) {
  return async (dispatch: DispatchFn): Promise<ActionResult> => {
    const result = await toActionResult(
      configsAPI.reloadConfigFile(apiConfig),
      'Error reload config file',
    );
    if (result.ok) dispatch(fetchConfigs(apiConfig));
    return result;
  };
}

export function restartCore(apiConfig: ClashAPIConfig) {
  return async (): Promise<ActionResult> =>
    toActionResult(configsAPI.restartCore(apiConfig), 'Error restart core');
}

export function upgradeCore(apiConfig: ClashAPIConfig) {
  return async (): Promise<ActionResult> =>
    toActionResult(configsAPI.upgradeCore(apiConfig), 'Error upgrade core');
}

export function upgradeGeo(apiConfig: ClashAPIConfig) {
  return async (dispatch: DispatchFn): Promise<ActionResult> => {
    const result = await toActionResult(configsAPI.upgradeGeo(apiConfig), 'Error upgrade geo');
    if (result.ok) dispatch(fetchConfigs(apiConfig));
    return result;
  };
}

export function upgradeUI(apiConfig: ClashAPIConfig) {
  return async (): Promise<ActionResult> =>
    toActionResult(configsAPI.upgradeUI(apiConfig), 'Error upgrade ui');
}

export function flushFakeIPPool(apiConfig: ClashAPIConfig) {
  return async (): Promise<ActionResult> =>
    toActionResult(configsAPI.flushFakeIPPool(apiConfig), 'Error flush FakeIP pool');
}

export function flushDNSCache(apiConfig: ClashAPIConfig) {
  return async (): Promise<ActionResult> =>
    toActionResult(configsAPI.flushDNSCache(apiConfig), 'Error flush DNS cache');
}

export const initialState: StateConfigs = {
  configs: {
    mode: 'rule',
    'find-process': 'on-demand',
    'log-level': 'info',
    sniffing: false,
    'unified-delay': false,
  },
  haveFetchedConfig: false,
};
