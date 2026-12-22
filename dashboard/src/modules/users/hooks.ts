import { useSuspenseQuery } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import * as React from 'react';

import * as usersAPI from '~/api/users';
import type { UserAccountStats } from '~/api/users';
import { userFilterText } from '~/store/users';
import { ClashAPIConfig } from '~/types';

export const USERS_QUERY_KEY = '/users';

export function useUsersQuery(apiConfig: ClashAPIConfig, autoRefresh: boolean) {
  return useSuspenseQuery({
    queryKey: [USERS_QUERY_KEY, apiConfig],
    queryFn: () => usersAPI.fetchUsers(apiConfig),
    refetchInterval: autoRefresh ? 3000 : false,
  });
}

export function useFilteredUsers(usersMap: Record<string, UserAccountStats>): UserAccountStats[] {
  const filterText = useAtomValue(userFilterText);
  return React.useMemo(() => {
    const list = Object.values(usersMap).sort((a, b) => a.name.localeCompare(b.name));
    const q = filterText.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (u) => u.name.toLowerCase().includes(q) || (u.id?.toLowerCase().includes(q) ?? false),
    );
  }, [usersMap, filterText]);
}
