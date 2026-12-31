import cx from 'clsx';
import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import {
  ChevronDown,
  ChevronUp,
  Link,
  RotateCw,
  Search,
  Sliders,
  X,
  Zap,
} from '~/components/shared/FeatherIcons';
import {
  HeaderActions,
  HeaderButton,
  HeaderIconButton,
  HeaderSearch,
  HeaderTab,
  HeaderTabs,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import { Popover } from '~/components/shared/Popover';
import { TextFilter } from '~/components/shared/TextFilter';
import { t } from '~/misc/i18n';
import { isDialerChained, useDialerSummary, useResetAllDialers } from '~/modules/dialers/hooks';
import { proxyFilterText } from '~/store/proxies';
import type { ClashAPIConfig } from '~/types';

import s from './ProxiesHeader.module.scss';
import Settings from './Settings';

type AppConfig = React.ComponentProps<typeof Settings>['appConfig'];

type Props = {
  groupCount: number;
  appConfig: AppConfig;
  apiConfig: ClashAPIConfig;
  isSettingsOpen: boolean;
  toggleSettings: () => void;
  closeSettings: () => void;
  onToggleCollapseAll: () => void;
  allCollapsed: boolean;
  isTestingAll: boolean;
  onTestAllGroups: () => void;
  dialersMap: Record<string, DialerInfo>;
  onOpenDialer: (name: string) => void;
};

export function ProxiesHeader({
  groupCount,
  appConfig,
  apiConfig,
  isSettingsOpen,
  toggleSettings,
  closeSettings,
  onToggleCollapseAll,
  allCollapsed,
  isTestingAll,
  onTestAllGroups,
  dialersMap,
  onOpenDialer,
}: Props) {
  const [isDialersOpen, setIsDialersOpen] = React.useState(false);
  const [dialerSearch, setDialerSearch] = React.useState('');
  const summary = useDialerSummary(dialersMap);
  const resetAllMutation = useResetAllDialers(apiConfig);

  const activeDialers = React.useMemo(() => {
    const all = Object.values(dialersMap);
    const q = dialerSearch.trim().toLowerCase();
    const base = q
      ? all.filter(
          (d) =>
            d.name.toLowerCase().includes(q) ||
            d.now.toLowerCase().includes(q) ||
            d.selected.toLowerCase().includes(q),
        )
      : all.filter((d) => isDialerChained(d) || d.override !== null);

    return base.sort((a, b) => {
      const aOver = a.override !== null ? 0 : 1;
      const bOver = b.override !== null ? 0 : 1;
      if (aOver !== bOver) return aOver - bOver;
      const aChain = isDialerChained(a) ? 0 : 1;
      const bChain = isDialerChained(b) ? 0 : 1;
      if (aChain !== bChain) return aChain - bChain;
      return a.name.localeCompare(b.name);
    });
  }, [dialersMap, dialerSearch]);

  const activeCount = React.useMemo(
    () => Object.values(dialersMap).filter((d) => isDialerChained(d) || d.override !== null).length,
    [dialersMap],
  );

  return (
    <PageHeader>
      <HeaderTitle>{t('Proxies')}</HeaderTitle>

      <HeaderTabs label={t('Proxies')}>
        <HeaderTab active label={t('proxy_groups')} count={groupCount} onClick={() => {}} />
      </HeaderTabs>

      <HeaderSearch className={s.search}>
        <TextFilter textAtom={proxyFilterText} placeholder={t('search_proxies_placeholder')} />
      </HeaderSearch>

      <HeaderActions className={s.actions}>
        {summary.total > 0 ? (
          <Popover
            isOpen={isDialersOpen}
            onClose={() => {
              setIsDialersOpen(false);
              setDialerSearch('');
            }}
            label={t('dialer_header_chip')}
            trigger={
              <button
                type="button"
                className={cx(s.dialerChipBtn, {
                  [s.dialerChipActive]: isDialersOpen || activeCount > 0,
                })}
                aria-expanded={isDialersOpen}
                title={t('dialer_gesture_hint')}
                onClick={() => setIsDialersOpen((v) => !v)}
              >
                <Link size={15} />
                <span className={s.dialerChipLabel}>{t('dialer_header_chip')}</span>
                {activeCount > 0 ? <span className={s.dialerChipCount}>{activeCount}</span> : null}
              </button>
            }
          >
            <div className={s.dialerPopover}>
              <div className={s.popoverHeader}>
                <span className={s.popoverTitle}>{t('dialer_header_active_title')}</span>
                {summary.overriddenNames.length > 0 ? (
                  <button
                    type="button"
                    className={s.resetAllBtn}
                    disabled={resetAllMutation.isPending}
                    onClick={() => resetAllMutation.mutate(summary.overriddenNames)}
                  >
                    <RotateCw size={12} />
                    {t('dialer_reset_all')}
                  </button>
                ) : null}
              </div>

              <div className={s.popoverSearchWrap}>
                <Search size={14} className={s.popoverSearchIcon} />
                <input
                  type="text"
                  className={s.popoverSearchInput}
                  value={dialerSearch}
                  onChange={(e) => setDialerSearch(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Escape' && dialerSearch) {
                      e.preventDefault();
                      e.stopPropagation();
                      setDialerSearch('');
                    }
                  }}
                  placeholder={t('search_dialers_placeholder')}
                  aria-label={t('search_dialers_placeholder')}
                  spellCheck={false}
                />
                {dialerSearch ? (
                  <button
                    type="button"
                    className={s.popoverSearchClear}
                    onClick={() => setDialerSearch('')}
                    aria-label={t('clear_input')}
                  >
                    <X size={13} />
                  </button>
                ) : null}
              </div>

              {activeDialers.length > 0 ? (
                <div className={s.dialerList}>
                  {activeDialers.map((d) => (
                    <button
                      key={d.name}
                      type="button"
                      className={s.dialerRow}
                      onClick={() => {
                        setIsDialersOpen(false);
                        setDialerSearch('');
                        onOpenDialer(d.name);
                      }}
                    >
                      <span className={s.dialerRowName} title={d.name}>
                        {d.name}
                      </span>
                      <span className={s.dialerRowRight}>
                        {d.override !== null ? (
                          <span className={s.dialerRowOver}>{t('dialer_overridden')}</span>
                        ) : null}
                        <span className={s.dialerRowHop} title={d.now}>
                          → {d.now}
                        </span>
                      </span>
                    </button>
                  ))}
                </div>
              ) : (
                <p className={s.popoverHint}>
                  {dialerSearch ? t('dialers_empty_title') : t('dialer_header_empty')}
                </p>
              )}

              {activeDialers.length > 0 && !dialerSearch ? (
                <p className={s.popoverHint}>{t('dialer_gesture_hint')}</p>
              ) : null}
            </div>
          </Popover>
        ) : null}

        <HeaderButton
          icon={<Zap size={17} />}
          label={isTestingAll ? t('testing_short') : t('test_latency')}
          title={t('test_all_groups')}
          busy={isTestingAll}
          disabled={isTestingAll || groupCount === 0}
          onClick={onTestAllGroups}
        />

        <HeaderButton
          icon={allCollapsed ? <ChevronDown size={17} /> : <ChevronUp size={17} />}
          label={allCollapsed ? t('expand_all') : t('collapse_all')}
          title={allCollapsed ? t('expand_all') : t('collapse_all_hint')}
          onClick={onToggleCollapseAll}
        />

        <Popover
          isOpen={isSettingsOpen}
          onClose={closeSettings}
          label={t('settings')}
          trigger={
            <HeaderIconButton
              icon={<Sliders size={17} />}
              label={t('settings')}
              active={isSettingsOpen}
              expanded={isSettingsOpen}
              onClick={toggleSettings}
            />
          }
        >
          <Settings appConfig={appConfig} />
        </Popover>
      </HeaderActions>
    </PageHeader>
  );
}
