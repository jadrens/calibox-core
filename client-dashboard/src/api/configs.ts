import { getURLAndInit } from '~/misc/request-helper';
import { ClashGeneralConfig, TunPartial } from '~/store/types';
import { ClashAPIConfig } from '~/types';

const endpoint = '/configs';
const overridesEndpoint = '/configs/overrides';
const flushFakeIPPoolEndpoint = '/cache/fakeip/flush';
const flushDNSCacheEndpoint = '/cache/dns/flush';
const dnsQueryEndpoint = '/dns/query';
const restartCoreEndpoint = '/restart';
const upgradeCoreEndpoint = '/upgrade';
const upgradeGeoEndpoint = '/upgrade/geo';
const upgradeUIEndpoint = '/upgrade/ui';

export type RuntimeOverrideItem = {
  key: string;
  category: 'general' | 'stats' | 'tun' | 'dns' | string;
  value: unknown;
  base_value?: unknown;
  active: boolean;
  updated_at: number;
};

export type RuntimeOverridesResponse = {
  persist_enabled: boolean;
  yaml_default: boolean;
  count: number;
  items: RuntimeOverrideItem[];
};

export async function fetchConfigs(apiConfig: ClashAPIConfig, signal?: AbortSignal) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + endpoint, { ...init, signal });
}

export async function fetchConfigOverrides(
  apiConfig: ClashAPIConfig,
): Promise<RuntimeOverridesResponse | null> {
  try {
    const { url, init } = getURLAndInit(apiConfig);
    const res = await fetch(url + overridesEndpoint, init);
    if (res.ok) return (await res.json()) as RuntimeOverridesResponse;
  } catch {
    // The page also works without the overrides
  }
  return null;
}

export async function deleteConfigOverride(apiConfig: ClashAPIConfig, key: string) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(`${url}${overridesEndpoint}/${encodeURIComponent(key)}`, {
    ...init,
    method: 'DELETE',
  });
}

export async function clearConfigOverrides(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + overridesEndpoint, {
    ...init,
    method: 'DELETE',
  });
}

type ClashConfigPartial = TunPartial<ClashGeneralConfig>;

export async function updateConfigs(apiConfig: ClashAPIConfig, o: ClashConfigPartial) {
  const { url, init } = getURLAndInit(apiConfig);
  const body = JSON.stringify(o);
  return await fetch(url + endpoint, { ...init, body, method: 'PATCH' });
}

export async function reloadConfigFile(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  const body = '{"path": "", "payload": ""}';
  return await fetch(url + endpoint + '?force=true', { ...init, body, method: 'PUT' });
}

export async function restartCore(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + restartCoreEndpoint, { ...init, body: '{}', method: 'POST' });
}

export async function upgradeCore(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + upgradeCoreEndpoint, { ...init, body: '{}', method: 'POST' });
}

export async function upgradeGeo(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + upgradeGeoEndpoint, { ...init, body: '{}', method: 'POST' });
}

export async function upgradeUI(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + upgradeUIEndpoint, { ...init, body: '{}', method: 'POST' });
}

export async function flushFakeIPPool(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + flushFakeIPPoolEndpoint, { ...init, method: 'POST' });
}

export async function flushDNSCache(apiConfig: ClashAPIConfig) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(url + flushDNSCacheEndpoint, { ...init, method: 'POST' });
}

export type DnsRecord = {
  name: string;
  type: number;
  TTL: number;
  data: string;
};

export type DnsQuestion = {
  name: string;
  type: number;
};

export type DnsQueryResponse = {
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
  Question?: DnsQuestion[];
  Answer?: DnsRecord[];
  Authority?: DnsRecord[];
  Additional?: DnsRecord[];
};

export async function queryDNS(apiConfig: ClashAPIConfig, name: string, type = 'A') {
  const { url, init } = getURLAndInit(apiConfig);
  const qs = new URLSearchParams({ name: name.trim(), type: type.trim() || 'A' }).toString();
  return await fetch(`${url}${dnsQueryEndpoint}?${qs}`, init);
}
