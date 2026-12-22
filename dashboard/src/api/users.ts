import { getURLAndInit } from '~/misc/request-helper';
import { ClashAPIConfig } from '~/types';

const endpoint = '/users';

export type UserAccountStats = {
  name: string;
  id: string | null;
  upload: number;
  download: number;
  limit: number | null;
  remaining: number | null;
  active: number;
};

export type UsersResponse = {
  users: Record<string, UserAccountStats>;
};

export async function fetchUsers(apiConfig: ClashAPIConfig): Promise<UsersResponse> {
  try {
    const { url, init } = getURLAndInit(apiConfig);
    const res = await fetch(url + endpoint, init);
    if (res.ok) return await res.json();
  } catch (err) {
    console.log('failed to fetch users', err);
  }
  return { users: {} };
}
