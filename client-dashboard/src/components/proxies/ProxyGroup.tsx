import cx from 'clsx';
import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import Collapsible from '~/components/shared/Collapsible';
import { ChevronUp, Crosshair, Search, X } from '~/components/shared/FeatherIcons';
import { GroupIcon, hasLeadingEmoji } from '~/components/shared/GroupIcons';
import { useVersion } from '~/hooks/useVersion';
import { t } from '~/misc/i18n';
import {
  useFilterAwareCollapse,
  useFilteredAndSorted,
  useFilterSegments,
  useGroupSearch,
  useScrolledPast,
  useSwitchProxy,
  useTestGroupLatency,
  useTestProxyLatency,
} from '~/modules/proxies/hooks';
import { getProxyLatency, matchesFilter, ProxiesAppConfig } from '~/modules/proxies/utils';
import { useStoreActions } from '~/store/StateProvider';
import { DelayMapping, ProxiesMapping, ProxyItem } from '~/store/types';
import { ClashAPIConfig } from '~/types';

import {
  getLatencyColor,
  ProxyCard,
  ProxyCardAction,
  ProxyCardHeader,
  ProxyCardNowRow,
} from './ProxyCard';
import s0 from './ProxyCard.module.scss';
import { ProxyList, ProxyListGroupedByProvider } from './ProxyList';

const { memo, useCallback, useEffect, useMemo, useRef, useState } = React;

const SWITCH_BEHAVIOR_META: Record<
  'trans-conn' | 'keep-conn' | 'reset-conn',
  { className: string; tipKey: string }
> = {
  'trans-conn': { className: s0.switchBadgeTrans, tipKey: 'switch_behavior_trans_tip' },
  'keep-conn': { className: s0.switchBadgeKeep, tipKey: 'switch_behavior_keep_tip' },
  'reset-conn': { className: s0.switchBadgeReset, tipKey: 'switch_behavior_reset_tip' },
};

function buildNowChain(proxies: ProxiesMapping, groupName: string): string | null {
  const group = proxies[groupName] as ProxyItem & { now?: string };
  if (!group?.now) return null;

  const parts: string[] = [group.now];
  let current = proxies[group.now] as ProxyItem & { now?: string };
  let depth = 0;

  while (current?.now && depth < 3) {
    const next = proxies[current.now];
    if (!next) break;
    parts.push(current.now);
    current = next as ProxyItem & { now?: string };
    depth++;
  }

  return parts.join(' › ');
}

type Props = {
  name: string;
  /** 显示用的短名（抽屉里去掉 [abc] 后缀），缺省为 name */
  label?: string;
  delay: DelayMapping;
  proxies: ProxiesMapping;
  isOpen: boolean;
  httpsLatencyTest: boolean;
  apiConfig: ClashAPIConfig;
  appConfig: ProxiesAppConfig;
  dialersMap?: Record<string, DialerInfo>;
  onOpenDialer?: (name: string) => void;
};

export const ProxyGroup = memo(function ProxyGroup({
  name,
  label,
  delay,
  proxies,
  isOpen,
  httpsLatencyTest,
  apiConfig,
  appConfig,
  dialersMap,
  onOpenDialer,
}: Props) {
  const group = proxies[name] as ProxyItem & { all?: string[]; now?: string; fixed?: string };
  const { all: allItems = [], type, now, fixed } = group || {};
  const switchBehavior = group?.['switch-behavior'];
  const switchBehaviorMeta =
    switchBehavior && Object.prototype.hasOwnProperty.call(SWITCH_BEHAVIOR_META, switchBehavior)
      ? SWITCH_BEHAVIOR_META[switchBehavior as keyof typeof SWITCH_BEHAVIOR_META]
      : undefined;
  // 组名本身命中搜索时，整组节点原样展示，不再逐个过滤
  const filterSegments = useFilterSegments();
  const nameMatched = matchesFilter(name, filterSegments);
  const all = useFilteredAndSorted(
    allItems,
    delay,
    appConfig.hideUnavailableProxies,
    appConfig.proxySortBy,
    nameMatched,
  );

  const nowChain = useMemo(() => buildNowChain(proxies, name), [proxies, name]);
  const nowLatency = useMemo(
    () => (now ? getProxyLatency(proxies, delay, now) : undefined),
    [proxies, delay, now],
  );
  const nowLatencyNumber =
    typeof nowLatency?.number === 'number' && nowLatency.number > 0 ? nowLatency.number : undefined;
  const nowLatencyColor = getLatencyColor(nowLatencyNumber, httpsLatencyTest);

  const version = useVersion(apiConfig);
  const iconSrc = group?.icon || undefined;
  const showIcon = Boolean(iconSrc) || !hasLeadingEmoji(label ?? name);

  const isSelectable = useMemo(
    () => ['Selector', version.meta && 'Fallback', version.meta && 'URLTest'].includes(type),
    [type, version.meta],
  );

  const {
    app: { updateCollapsibleIsOpen },
  } = useStoreActions();

  const onToggle = useCallback(
    (next: boolean) => updateCollapsibleIsOpen('proxyGroup', name, next),
    [updateCollapsibleIsOpen, name],
  );
  const [effectiveIsOpen, toggle] = useFilterAwareCollapse({ isOpen, nameMatched, onToggle });

  const switchProxy = useSwitchProxy(apiConfig);
  const itemOnTapCallback = useCallback(
    (proxyName: string) => {
      if (!isSelectable) return;
      switchProxy(name, proxyName);
    },
    [switchProxy, name, isSelectable],
  );

  const onTestLatency = useTestProxyLatency(apiConfig, appConfig);
  const [isTestingGroup, onTestGroup] = useTestGroupLatency(apiConfig, appConfig, name, allItems);

  // 组内搜索：组展开后节点可能要翻很久，在这个组里再筛一遍
  const { query, setQuery, shown } = useGroupSearch(all);
  const [searchOpen, setSearchOpen] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const closeSearch = useCallback(() => {
    setSearchOpen(false);
    setQuery('');
  }, [setQuery]);
  // 收起时把搜索也一并清掉，下次展开是完整列表
  useEffect(() => {
    if (!effectiveIsOpen) closeSearch();
  }, [effectiveIsOpen, closeSearch]);
  // 打开搜索（或已打开时再点一次）都聚焦输入框；focus 会把它滚进视野
  const [focusTick, setFocusTick] = useState(0);
  useEffect(() => {
    if (focusTick > 0) searchInputRef.current?.focus();
  }, [focusTick]);
  const openSearch = useCallback(() => {
    if (!effectiveIsOpen) toggle();
    setSearchOpen(true);
    setFocusTick((n) => n + 1);
  }, [effectiveIsOpen, toggle]);
  const onSearchKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key === 'Escape') closeSearch();
    },
    [closeSearch],
  );

  // 组标题滚出屏幕后，左下角浮出快捷条（搜索 / 收起），省得翻回顶部
  const headerRef = useRef<HTMLDivElement>(null);
  const headerPast = useScrolledPast(headerRef, effectiveIsOpen);
  const collapseFromFloat = useCallback(() => {
    toggle();
    // 收起后下面的内容会整体上移，把视野拉回这个组的标题，别让人找不到刚才在哪
    // 顶栏是 sticky 的，会盖住滚到最上面的标题，按它此刻的实际高度留出间距
    requestAnimationFrame(() => {
      const el = headerRef.current;
      if (!el) return;
      const pageHeaderBottom = document.querySelector('header')?.getBoundingClientRect().bottom;
      el.style.scrollMarginTop = `${Math.max(0, pageHeaderBottom ?? 0) + 12}px`;
      el.scrollIntoView({ block: 'start' });
    });
  }, [toggle]);

  // 定位当前节点：展开本组并把选中的节点滚到屏幕中间
  const listRef = useRef<HTMLDivElement>(null);
  const locateNow = useCallback(() => {
    // 组内搜索可能把当前节点筛掉了，先清掉
    closeSearch();
    const scroll = () => {
      const el = listRef.current?.querySelector<HTMLElement>('[aria-current]');
      if (!el) {
        headerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
      }
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      el.focus({ preventScroll: true });
    };
    if (effectiveIsOpen) {
      requestAnimationFrame(scroll);
    } else {
      toggle();
      // 等 Collapsible 展开动画（0.3s）结束，高度定下来再滚
      setTimeout(scroll, 340);
    }
  }, [closeSearch, effectiveIsOpen, toggle]);

  const listProps = {
    all,
    delay,
    httpsLatencyTest,
    now,
    isSelectable,
    itemOnTapCallback,
    onTestLatency,
    proxies,
    dialersMap,
    onOpenDialer,
  };

  return (
    <ProxyCard>
      <ProxyCardHeader
        name={name}
        label={label}
        icon={
          showIcon ? <GroupIcon key={iconSrc} name={name} src={iconSrc} size={15} /> : undefined
        }
        type={type}
        isOpen={effectiveIsOpen}
        toggle={toggle}
        headerRef={headerRef}
        onTest={onTestGroup}
        isTesting={isTestingGroup}
        extraActions={
          <>
            {now ? (
              <ProxyCardAction onClick={locateNow} title={t('locate_now')}>
                <Crosshair size={15} />
              </ProxyCardAction>
            ) : null}
            <ProxyCardAction onClick={openSearch} title={t('group_search')}>
              <Search size={15} />
            </ProxyCardAction>
          </>
        }
        latency={nowLatencyNumber}
        latencyColor={nowLatencyColor}
        badges={
          fixed || switchBehaviorMeta ? (
            <>
              {switchBehaviorMeta ? (
                <span
                  className={cx(s0.switchBadge, switchBehaviorMeta.className)}
                  title={t(switchBehaviorMeta.tipKey)}
                >
                  {switchBehavior}
                </span>
              ) : null}
              {fixed ? (
                <span className={s0.fixedBadge} title={t('group_fixed_tip')}>
                  {t('group_fixed')}
                </span>
              ) : null}
            </>
          ) : null
        }
      />

      <ProxyCardNowRow nowName={nowChain} nowColor={nowLatencyColor} />

      <Collapsible isOpen={effectiveIsOpen}>
        {searchOpen ? (
          <div className={s0.groupSearch}>
            <Search size={14} className={s0.groupSearchIcon} />
            <input
              ref={searchInputRef}
              className={s0.groupSearchInput}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={onSearchKeyDown}
              placeholder={t('group_search_placeholder')}
              aria-label={t('group_search')}
              spellCheck={false}
            />
            {query ? <span className={s0.groupSearchCount}>{shown.length}</span> : null}
            <button
              type="button"
              className={s0.groupSearchClose}
              onClick={closeSearch}
              aria-label={t('close')}
              title={t('close')}
            >
              <X size={14} />
            </button>
          </div>
        ) : null}
        <div ref={listRef}>
          {query && shown.length === 0 ? (
            <p className={s0.groupSearchEmpty}>{t('group_search_empty')}</p>
          ) : appConfig.proxyGroupByProvider ? (
            <ProxyListGroupedByProvider {...listProps} all={shown} />
          ) : (
            <ProxyList {...listProps} all={shown} />
          )}
        </div>
      </Collapsible>

      {effectiveIsOpen ? (
        // 高度为 0 的 sticky 锚点贴在卡片底部：卡片底边还在屏幕下方时它会钉在视口底，
        // 快捷条从它往上浮；卡片整个滚走了它也跟着走，不会串到别的组上。
        // 快捷条显示时锚点撑出高度，组末尾留出空位，避免盖住最后一排
        <div className={cx(s0.floatAnchor, { [s0.floatAnchorReserve]: headerPast })}>
          <div
            className={cx(s0.floatBar, { [s0.floatBarShown]: headerPast })}
            aria-hidden={!headerPast}
          >
            <span className={s0.floatName} title={name}>
              {label ?? name}
            </span>
            <button
              type="button"
              className={s0.floatBtn}
              onClick={openSearch}
              tabIndex={headerPast ? 0 : -1}
              title={t('group_search')}
              aria-label={t('group_search')}
            >
              <Search size={16} />
            </button>
            <button
              type="button"
              className={s0.floatBtn}
              onClick={collapseFromFloat}
              tabIndex={headerPast ? 0 : -1}
              title={t('collapse_group')}
              aria-label={t('collapse_group')}
            >
              <ChevronUp size={18} />
            </button>
          </div>
        </div>
      ) : null}
    </ProxyCard>
  );
});
