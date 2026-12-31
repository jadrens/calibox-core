import { getURLAndInit } from '~/misc/request-helper';
import { ClashAPIConfig } from '~/types';

// 侧边栏靠这个请求挂起，连不上的后端不能让整个界面一直转圈
const VERSION_TIMEOUT_MS = 5000;

type VersionData = {
  version?: string;
  premium?: boolean;
  meta?: boolean;
};

/** Raw GET /version, for callers that need the status and error body rather than a fallback. */
export function requestVersion(apiConfig: ClashAPIConfig, signal?: AbortSignal) {
  const { url, init } = getURLAndInit(apiConfig);
  return fetch(url + '/version', { ...init, signal });
}

export async function fetchVersion(
  endpoint: string,
  apiConfig: ClashAPIConfig,
): Promise<VersionData> {
  let json = {};
  try {
    const { url, init } = getURLAndInit(apiConfig);
    const res = await fetch(url + endpoint, {
      ...init,
      signal: AbortSignal.timeout(VERSION_TIMEOUT_MS),
    });
    if (res.ok) {
      json = await res.json();
    }
  } catch (err) {
    // log and ignore

    console.log(`failed to fetch ${endpoint}`, err);
  }
  return json;
}
