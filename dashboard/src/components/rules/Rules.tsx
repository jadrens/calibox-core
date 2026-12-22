import cx from 'clsx';
import * as React from 'react';

import { Plus, RefreshCw } from '~/components/shared/FeatherIcons';
import {
  HeaderActions,
  HeaderButton,
  HeaderSearch,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import { TextFilter } from '~/components/shared/TextFilter';
import { t } from '~/misc/i18n';
import { RouteRulesPanel } from '~/modules/capture/RouteRulesPanel';
import { useFilteredRules, useRulesQuery, useRuleTypes } from '~/modules/rules/hooks';
import { ruleFilterText } from '~/store/rules';
import { ClashAPIConfig } from '~/types';

import s from './Rules.module.scss';

type Props = {
  apiConfig: ClashAPIConfig;
};

const MAX_RENDERED_RULES = 1000;

export default function Rules({ apiConfig }: Props) {
  const { data, refetch, isFetching } = useRulesQuery(apiConfig);
  const rules = data.rules ?? [];
  const [selectedType, setSelectedType] = React.useState('');
  const [showDynamicPanel, setShowDynamicPanel] = React.useState(true);

  const ruleTypes = useRuleTypes(rules);
  const filtered = useFilteredRules(rules, selectedType);
  const displayed = filtered.slice(0, MAX_RENDERED_RULES);

  return (
    <div className={s.page}>
      <PageHeader>
        <HeaderTitle>
          {t('Rules')} ({filtered.length})
        </HeaderTitle>

        <HeaderSearch className={s.search}>
          <TextFilter textAtom={ruleFilterText} placeholder={t('search_rules_placeholder')} />
        </HeaderSearch>

        <HeaderActions>
          <HeaderButton
            variant={showDynamicPanel ? 'primary' : 'ghost'}
            icon={<Plus size={16} />}
            label={t('route_rules_title')}
            onClick={() => setShowDynamicPanel((v) => !v)}
          />
          <HeaderButton
            icon={<RefreshCw size={16} />}
            label={t('refresh')}
            onClick={() => refetch()}
            disabled={isFetching}
          />
        </HeaderActions>
      </PageHeader>

      <div className={s.content}>
        {showDynamicPanel ? (
          <RouteRulesPanel apiConfig={apiConfig} active={showDynamicPanel} embedded />
        ) : null}
        {ruleTypes.length > 1 ? (
          <div className={s.chips}>
            <button
              type="button"
              className={cx(s.chip, selectedType === '' && s.chipActive)}
              onClick={() => setSelectedType('')}
            >
              <span>{t('All')}</span>
              <span className={s.chipCount}>{rules.length}</span>
            </button>
            {ruleTypes.map(([type, count]) => (
              <button
                key={type}
                type="button"
                className={cx(s.chip, selectedType === type && s.chipActive)}
                onClick={() => setSelectedType(selectedType === type ? '' : type)}
              >
                <span>{type}</span>
                <span className={s.chipCount}>{count}</span>
              </button>
            ))}
          </div>
        ) : null}

        {displayed.length === 0 ? (
          <div className={s.empty}>
            <h3>{t('rules_empty_title')}</h3>
            <p>{t('rules_empty_hint')}</p>
          </div>
        ) : (
          <div className={s.listCard}>
            {displayed.map(({ rule, index }) => (
              <div key={`${index}-${rule.type}-${rule.payload}`} className={s.row}>
                <span className={s.index}>#{index}</span>
                <span className={s.typeBadge}>{rule.type}</span>
                <span className={s.payload}>{rule.payload || '—'}</span>
                <span className={s.proxy}>{rule.proxy}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
