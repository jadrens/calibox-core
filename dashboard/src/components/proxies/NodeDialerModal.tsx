import cx from 'clsx';
import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import BaseModal from '~/components/shared/BaseModal';
import { Check, Lock, RotateCw, Search, X, Zap } from '~/components/shared/FeatherIcons';
import { t } from '~/misc/i18n';
import {
  isDialerChained,
  resolveDialerCandidates,
  useResetDialer,
  useSetDialer,
} from '~/modules/dialers/hooks';
import { getProxyLatency } from '~/modules/proxies/utils';
import type { DelayMapping, ProxiesMapping } from '~/store/types';
import type { ClashAPIConfig } from '~/types';

import s from './NodeDialerModal.module.scss';
import { ProxyNameIcon, ProxyTypeLabel } from './Proxy';
import { getLatencyColor } from './ProxyCard';
import { ProxyLatency } from './ProxyLatency';

type Props = {
  nodeName: string | null;
  dialerInfo?: DialerInfo;
  allOutboundNames: string[];
  proxies: ProxiesMapping;
  delay: DelayMapping;
  httpsLatencyTest: boolean;
  apiConfig: ClashAPIConfig;
  onTestLatency: (name: string, providerName?: string) => void;
  onClose: () => void;
};

export function NodeDialerModal({
  nodeName,
  dialerInfo,
  allOutboundNames,
  proxies,
  delay,
  httpsLatencyTest,
  apiConfig,
  onTestLatency,
  onClose,
}: Props) {
  const isOpen = Boolean(nodeName && dialerInfo);
  const [filter, setFilter] = React.useState('');
  const searchRef = React.useRef<HTMLInputElement>(null);

  const setDialerMutation = useSetDialer(apiConfig);
  const resetDialerMutation = useResetDialer(apiConfig);
  const isBusy = setDialerMutation.isPending || resetDialerMutation.isPending;

  React.useEffect(() => {
    if (isOpen) {
      setFilter('');
    }
  }, [isOpen, nodeName]);

  const targetProxy = nodeName ? proxies[nodeName] : undefined;
  const targetLatency = nodeName ? getProxyLatency(proxies, delay, nodeName) : undefined;
  const targetIsTesting = Boolean(nodeName && delay[nodeName]?.testing);
  const targetLatencyNum =
    typeof targetLatency?.number === 'number' && targetLatency.number > 0
      ? targetLatency.number
      : undefined;

  const q = filter.trim().toLowerCase();

  const filteredGroups = React.useMemo(() => {
    if (!dialerInfo || dialerInfo.locked) return [];
    if (!q) return dialerInfo.groups;
    return dialerInfo.groups.filter(
      (g) => g.name.toLowerCase().includes(q) || g.now.toLowerCase().includes(q),
    );
  }, [dialerInfo, q]);

  const filteredCandidates = React.useMemo(() => {
    if (!dialerInfo || dialerInfo.locked) return [];
    const raw = resolveDialerCandidates(dialerInfo, allOutboundNames);
    const groupNames = new Set(dialerInfo.groups.map((g) => g.name));
    const list = raw.filter((c) => !groupNames.has(c));
    // Sort DIRECT first, then default, then currently selected, then alphabetical
    list.sort((a, b) => {
      if (a === 'DIRECT') return -1;
      if (b === 'DIRECT') return 1;
      const aSel = a === dialerInfo.selected ? 0 : 1;
      const bSel = b === dialerInfo.selected ? 0 : 1;
      if (aSel !== bSel) return aSel - bSel;
      const aDef = a === dialerInfo.default ? 0 : 1;
      const bDef = b === dialerInfo.default ? 0 : 1;
      if (aDef !== bDef) return aDef - bDef;
      return a.localeCompare(b);
    });
    if (!q) return list;
    return list.filter((c) => c.toLowerCase().includes(q));
  }, [dialerInfo, allOutboundNames, q]);

  const pickHop = React.useCallback(
    (choice: string) => {
      if (!dialerInfo || dialerInfo.locked || isBusy) return;
      if (choice === dialerInfo.selected && dialerInfo.override !== null) return;
      setDialerMutation.mutate({ name: dialerInfo.name, choice });
    },
    [dialerInfo, isBusy, setDialerMutation],
  );

  const handleReset = React.useCallback(() => {
    if (!dialerInfo || dialerInfo.override === null || isBusy) return;
    resetDialerMutation.mutate(dialerInfo.name);
  }, [dialerInfo, isBusy, resetDialerMutation]);

  const testTargetNode = React.useCallback(() => {
    if (!nodeName || targetIsTesting) return;
    onTestLatency(nodeName, targetProxy?.providerName);
  }, [nodeName, targetIsTesting, onTestLatency, targetProxy?.providerName]);

  const onSearchKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (e.key === 'Escape' && filter) {
        e.preventDefault();
        e.stopPropagation();
        setFilter('');
      }
    },
    [filter],
  );

  if (!dialerInfo || !nodeName) {
    return null;
  }

  const chained = isDialerChained(dialerInfo);
  const overridden = dialerInfo.override !== null;
  const followingGroup = dialerInfo.selected !== dialerInfo.now;

  return (
    <BaseModal
      isOpen={isOpen}
      onRequestClose={onClose}
      title={t('dialer_modal_title', { name: nodeName })}
    >
      <div className={s.dialog}>
        <div className={s.header}>
          <div className={s.titleGroup}>
            <div className={s.titleRow}>
              <ProxyNameIcon name={nodeName} proxy={targetProxy} />
              <h3 className={s.title} title={nodeName}>
                {nodeName}
              </h3>
            </div>
            <div className={s.badges}>
              {targetProxy?.type ? (
                <span className={s.typeBadge}>
                  <ProxyTypeLabel type={targetProxy.type} />
                </span>
              ) : null}
              {chained ? (
                <span className={cx(s.statusBadge, s.statusChained)}>
                  {t('dialer_chained_badge')}
                </span>
              ) : null}
              {overridden ? (
                <span className={cx(s.statusBadge, s.statusOverridden)}>
                  {t('dialer_overridden')}
                </span>
              ) : null}
              {dialerInfo.locked ? (
                <span className={cx(s.statusBadge, s.statusLocked)}>
                  <Lock size={11} />
                  {t('dialer_locked_badge')}
                </span>
              ) : null}
            </div>
          </div>

          <button
            type="button"
            className={s.closeBtn}
            onClick={onClose}
            aria-label={t('close')}
            title={t('close')}
          >
            <X size={18} />
          </button>
        </div>

        <div className={s.summaryBar}>
          <div className={s.chainInfo}>
            <div className={s.chainMain}>
              <span className={s.chainLabel}>{t('dialer_now')}:</span>
              <span className={s.chainHop} title={dialerInfo.now}>
                {dialerInfo.now}
              </span>
              {followingGroup ? (
                <span className={s.chainMeta}>
                  ({t('dialer_selected')}: {dialerInfo.selected})
                </span>
              ) : null}
            </div>
            <div className={s.chainMeta}>
              {t('dialer_default')}: {dialerInfo.default}
            </div>
          </div>

          <div className={s.summaryActions}>
            <ProxyLatency
              number={targetLatencyNum}
              color={getLatencyColor(targetLatencyNum, httpsLatencyTest)}
              isTesting={targetIsTesting}
              onClick={testTargetNode}
            />
            <button
              type="button"
              className={s.actionBtn}
              onClick={testTargetNode}
              disabled={targetIsTesting}
              title={t('test_latency')}
            >
              <Zap size={14} />
              {t('test_latency')}
            </button>
            {overridden && !dialerInfo.locked ? (
              <button
                type="button"
                className={s.actionBtn}
                onClick={handleReset}
                disabled={isBusy}
                title={t('dialer_reset')}
              >
                <RotateCw size={13} />
                {t('dialer_reset')}
              </button>
            ) : null}
          </div>
        </div>

        {dialerInfo.locked ? (
          <div className={s.lockedBanner}>
            <Lock size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{t('dialer_locked_hint')}</span>
          </div>
        ) : (
          <>
            <div className={s.searchWrap}>
              <Search size={15} className={s.searchIcon} />
              <input
                ref={searchRef}
                type="text"
                className={s.searchInput}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                onKeyDown={onSearchKeyDown}
                placeholder={t('dialer_filter_hops_placeholder')}
                aria-label={t('dialer_filter_hops_placeholder')}
                spellCheck={false}
              />
              {filter ? (
                <button
                  type="button"
                  className={s.clearBtn}
                  onClick={() => {
                    setFilter('');
                    searchRef.current?.focus();
                  }}
                  aria-label={t('clear_input')}
                  title={t('clear_input')}
                >
                  <X size={14} />
                </button>
              ) : null}
            </div>

            <div className={s.body}>
              {filteredGroups.length > 0 ? (
                <div className={s.section}>
                  <div className={s.sectionTitle}>{t('dialer_groups_section')}</div>
                  <div
                    className={s.optionList}
                    role="listbox"
                    aria-label={t('dialer_groups_section')}
                  >
                    {filteredGroups.map((g) => {
                      const selected = dialerInfo.selected === g.name;
                      const isDefault = dialerInfo.default === g.name;
                      return (
                        <div
                          key={g.name}
                          role="option"
                          tabIndex={0}
                          aria-selected={selected}
                          className={cx(s.optionRow, {
                            [s.optionSelected]: selected,
                            [s.optionDisabled]: isBusy,
                          })}
                          onClick={() => pickHop(g.name)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              pickHop(g.name);
                            }
                          }}
                        >
                          <div className={s.optionLeft}>
                            <span className={s.checkSlot}>
                              {selected ? <Check size={15} /> : null}
                            </span>
                            <span className={s.optionName} title={g.name}>
                              {g.name}
                            </span>
                            {isDefault ? (
                              <span className={s.defaultPill}>{t('dialer_default_badge')}</span>
                            ) : null}
                          </div>
                          <div className={s.optionRight}>
                            <span className={s.optionSub}>
                              {t('dialer_follow_group')} · {g.now}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : null}

              {filteredCandidates.length > 0 ? (
                <div className={s.section}>
                  <div className={s.sectionTitle}>{t('dialer_outbounds_section')}</div>
                  <div
                    className={s.optionList}
                    role="listbox"
                    aria-label={t('dialer_outbounds_section')}
                  >
                    {filteredCandidates.map((cand) => {
                      const selected = dialerInfo.selected === cand;
                      const isDefault = dialerInfo.default === cand;
                      const candProxy = proxies[cand];
                      const candLatency =
                        cand !== 'DIRECT' ? getProxyLatency(proxies, delay, cand) : undefined;
                      const candIsTesting = Boolean(cand !== 'DIRECT' && delay[cand]?.testing);
                      const candLatencyNum =
                        typeof candLatency?.number === 'number' && candLatency.number > 0
                          ? candLatency.number
                          : undefined;

                      return (
                        <div
                          key={cand}
                          role="option"
                          tabIndex={0}
                          aria-selected={selected}
                          className={cx(s.optionRow, {
                            [s.optionSelected]: selected,
                            [s.optionDisabled]: isBusy,
                          })}
                          onClick={() => pickHop(cand)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              pickHop(cand);
                            }
                          }}
                        >
                          <div className={s.optionLeft}>
                            <span className={s.checkSlot}>
                              {selected ? <Check size={15} /> : null}
                            </span>
                            {cand !== 'DIRECT' ? (
                              <ProxyNameIcon name={cand} proxy={candProxy} />
                            ) : null}
                            <span className={s.optionName} title={cand}>
                              {cand}
                            </span>
                            {isDefault ? (
                              <span className={s.defaultPill}>{t('dialer_default_badge')}</span>
                            ) : null}
                          </div>
                          <div className={s.optionRight}>
                            {cand !== 'DIRECT' && candProxy?.type ? (
                              <span className={s.optionSub}>
                                <ProxyTypeLabel type={candProxy.type} />
                              </span>
                            ) : null}
                            {cand !== 'DIRECT' && candProxy ? (
                              <ProxyLatency
                                number={candLatencyNum}
                                color={getLatencyColor(candLatencyNum, httpsLatencyTest)}
                                isTesting={candIsTesting}
                                onClick={() => {
                                  if (!candIsTesting) {
                                    onTestLatency(cand, candProxy.providerName);
                                  }
                                }}
                              />
                            ) : null}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : null}

              {filteredGroups.length === 0 && filteredCandidates.length === 0 ? (
                <div className={s.empty}>{t('dialer_no_matching_hops')}</div>
              ) : null}
            </div>
          </>
        )}
      </div>
    </BaseModal>
  );
}
