import { useSuspenseQuery } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import * as React from 'react';

import * as rulesAPI from '~/api/rules';
import type { RuleItem } from '~/api/rules';
import { ruleFilterText } from '~/store/rules';
import { ClashAPIConfig } from '~/types';

export const RULES_QUERY_KEY = '/rules';

export function useRulesQuery(apiConfig: ClashAPIConfig) {
  return useSuspenseQuery({
    queryKey: [RULES_QUERY_KEY, apiConfig],
    queryFn: () => rulesAPI.fetchRules(apiConfig),
    staleTime: 30_000,
  });
}

export function useFilteredRules(rules: RuleItem[], selectedType: string) {
  const filterText = useAtomValue(ruleFilterText);
  return React.useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return rules
      .map((rule, index) => ({ rule, index: index + 1 }))
      .filter(({ rule }) => {
        if (selectedType && rule.type !== selectedType) return false;
        if (!q) return true;
        return (
          rule.type.toLowerCase().includes(q) ||
          rule.payload.toLowerCase().includes(q) ||
          rule.proxy.toLowerCase().includes(q)
        );
      });
  }, [rules, filterText, selectedType]);
}

export function useRuleTypes(rules: RuleItem[]) {
  return React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of rules) {
      counts.set(r.type, (counts.get(r.type) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [rules]);
}
