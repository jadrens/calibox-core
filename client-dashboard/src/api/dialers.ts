import { getURLAndInit } from '~/misc/request-helper';
import { ClashAPIConfig } from '~/types';

const endpoint = '/dialers';

export type DialerGroup = {
  name: string;
  all: string[];
  now: string;
};

export type DialerInfo = {
  name: string;
  default: string;
  override: string | null;
  selected: string;
  now: string;
  groups: DialerGroup[];
  locked?: boolean;
  candidates?: string[];
};

export type DialersResponse = {
  dialers: Record<string, DialerInfo>;
};

export async function fetchDialers(apiConfig: ClashAPIConfig): Promise<DialersResponse> {
  try {
    const { url, init } = getURLAndInit(apiConfig);
    const res = await fetch(url + endpoint, init);
    if (res.ok) return await res.json();
  } catch (err) {
    console.log('failed to fetch dialers', err);
  }
  return { dialers: {} };
}

export async function setDialer(apiConfig: ClashAPIConfig, name: string, choice: string) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(`${url}${endpoint}/${encodeURIComponent(name)}`, {
    ...init,
    method: 'PUT',
    body: JSON.stringify({ name: choice }),
  });
}

export async function resetDialer(apiConfig: ClashAPIConfig, name: string) {
  const { url, init } = getURLAndInit(apiConfig);
  return await fetch(`${url}${endpoint}/${encodeURIComponent(name)}`, {
    ...init,
    method: 'DELETE',
  });
}
