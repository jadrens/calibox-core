import { getURLAndInit } from '~/misc/request-helper';
import { ClashAPIConfig } from '~/types';

const endpoint = '/rules';

export type RuleItem = {
  type: string;
  payload: string;
  proxy: string;
};

export type RulesResponse = {
  rules: RuleItem[];
};

export async function fetchRules(apiConfig: ClashAPIConfig): Promise<RulesResponse> {
  try {
    const { url, init } = getURLAndInit(apiConfig);
    const res = await fetch(url + endpoint, init);
    if (res.ok) return await res.json();
  } catch (err) {
    console.log('failed to fetch rules', err);
  }
  return { rules: [] };
}
