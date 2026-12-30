import cx from 'clsx';
import * as React from 'react';

import type { DialerInfo } from '~/api/dialers';
import { ChevronDown } from '~/components/shared/FeatherIcons';
import { Popover } from '~/components/shared/Popover';
import { t } from '~/misc/i18n';
import { getProxyLatency } from '~/modules/proxies/utils';
import { DelayMapping, ProxiesMapping, ProxyItem } from '~/store/types';

import { Proxy, ProxyNameIcon, ProxyTypeLabel, useLongPress } from './Proxy';
import s0 from './Proxy.module.scss';
import { getLatencyColor } from './ProxyCard';
import { ProxyLatency } from './ProxyLatency';

const { memo, useCallback, useState } = React;

type Props = {
  /** 基础节点名 */
  name: string;
  variants: string[];
  hasBase?: boolean;
  proxies: ProxiesMapping;
  delay: DelayMapping;
  httpsLatencyTest: boolean;
  onTestLatency: (name: string, providerName?: string) => void;
  now?: string;
  isSelectable?: boolean;
  onClick?: (proxyName: string) => unknown;
  getProxy: (name: string) => ProxyItem;
  dialersMap?: Record<string, DialerInfo>;
  onOpenDialer?: (name: string) => void;
};

/**
 * 基础节点和它的 {标记} 中继变体合成的「菜单节点」。点它不选中基础节点，
 * 而是在原地弹出一个小面板，基础节点和各变体在面板里各自选中、测速。
 * 长按 / 右键菜单卡片：选中了某个成员就只测它，否则一次测完所有成员；卡片上只显示当前选中成员（如果在这个菜单里）的延迟。
 */
export const ProxyMenu = memo(function ProxyMenu({
  name,
  variants,
  hasBase = true,
  proxies,
  delay,
  httpsLatencyTest,
  onTestLatency,
  now,
  isSelectable,
  onClick,
  getProxy,
  dialersMap,
  onOpenDialer,
}: Props) {
  const [isOpen, setIsOpen] = useState(false);
  const open = useCallback(() => setIsOpen((x) => !x), []);
  const close = useCallback(() => setIsOpen(false), []);

  const members = React.useMemo(
    () => (hasBase ? [name, ...variants] : variants),
    [hasBase, name, variants],
  );
  const nowMember = now && members.includes(now) ? now : undefined;
  const nowLatency = nowMember ? getProxyLatency(proxies, delay, nowMember)?.number : undefined;
  const hasLatency = typeof nowLatency === 'number' && nowLatency > 0;
  const nowDialer = nowMember && nowMember !== name ? proxies[nowMember]?.['dialer-proxy'] : '';
  const base = getProxy(hasBase ? name : (nowMember ?? variants[0]));
  // 选中的是变体时，把它比基础节点多出来的后缀（foo{vhk} 的 {vhk}）单独拎出来标在卡片上。
  // 不拼进名字里：名字会被省略号截断，后缀恰好在最末尾，最容易被吃掉
  const nowSuffix = nowMember && nowMember !== name ? nowMember.slice(name.length) : '';

  const onKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        open();
      }
    },
    [open],
  );

  const selectMember = useCallback(
    (proxyName: string) => {
      if (!isSelectable || !onClick) return;
      onClick(proxyName);
      setIsOpen(false);
    },
    [isSelectable, onClick],
  );

  // 已选中某个成员时只测它，卡片上显示的也只有它的延迟；没选中才全测
  const testMembers = useCallback(() => {
    for (const member of nowMember ? [nowMember] : members) {
      if (delay[member]?.testing) continue;
      onTestLatency(member, getProxy(member).providerName);
    }
  }, [nowMember, members, delay, onTestLatency, getProxy]);
  const pressHandlers = useLongPress(testMembers, open);

  const trigger = (
    <div
      className={cx(s0.proxy, s0.menu, { [s0.now]: !!nowMember, [s0.menuOpen]: isOpen })}
      {...pressHandlers}
      onKeyDown={onKeyDown}
      role="button"
      tabIndex={0}
      aria-haspopup="dialog"
      aria-expanded={isOpen}
      aria-current={nowMember ? true : undefined}
      title={t('relay_menu_tip', { n: variants.length })}
    >
      <div className={s0.topRow}>
        <span className={s0.nameWrap}>
          <ProxyNameIcon name={name} proxy={base} />
          <span className={s0.proxyName} title={nowMember ?? name}>
            {name}
          </span>
        </span>
        {nowSuffix ? (
          <span className={s0.menuPick} title={nowMember}>
            {nowSuffix}
          </span>
        ) : null}
        <span className={s0.menuBadge}>
          {hasBase ? '+' : ''}
          {variants.length}
          <ChevronDown size={11} />
        </span>
      </div>
      <div className={s0.bottomRow}>
        <span className={s0.proxyType}>
          {nowDialer ? `→ ${nowDialer}` : <ProxyTypeLabel type={base.type} />}
        </span>
        {nowMember ? (
          <ProxyLatency
            number={hasLatency ? nowLatency : undefined}
            color={getLatencyColor(hasLatency ? nowLatency : undefined, httpsLatencyTest)}
          />
        ) : null}
      </div>
    </div>
  );

  return (
    <Popover
      isOpen={isOpen}
      onClose={close}
      trigger={trigger}
      align="left"
      label={name}
      anchorClassName={s0.menuAnchor}
    >
      <div className={s0.menuPanel}>
        {members.map((member) => (
          <Proxy
            key={member}
            name={member}
            proxy={getProxy(member)}
            latency={getProxyLatency(proxies, delay, member)}
            httpsLatencyTest={httpsLatencyTest}
            onTestLatency={onTestLatency}
            onClick={selectMember}
            isSelectable={isSelectable}
            now={member === now}
            dialerProxy={member === name ? undefined : proxies[member]?.['dialer-proxy']}
            baseName={member === name ? undefined : name}
            dialerInfo={dialersMap?.[member]}
            onOpenDialer={onOpenDialer}
          />
        ))}
      </div>
    </Popover>
  );
}, sameMenuProps);

/**
 * delay 是整张表，任何一个节点测速都会换一份新表。菜单只关心自己成员的那几项，
 * mergeDelayMapping 对没变的项保留原引用，逐项比引用即可；其余 props 照常浅比较。
 */
function sameMenuProps(prev: Props, next: Props) {
  for (const key of Object.keys(next) as (keyof Props)[]) {
    if (key === 'delay' || key === 'variants') continue;
    if (prev[key] !== next[key]) return false;
  }
  if (prev.variants !== next.variants) {
    if (prev.variants.length !== next.variants.length) return false;
    if (prev.variants.some((v, i) => v !== next.variants[i])) return false;
  }
  if (prev.delay === next.delay) return true;
  if ((next.hasBase ?? true) && prev.delay[next.name] !== next.delay[next.name]) return false;
  return next.variants.every((v) => prev.delay[v] === next.delay[v]);
}
