import cx from 'clsx';
import * as React from 'react';

import { ChevronDown, Zap } from '~/components/shared/FeatherIcons';
import { getProxyTypeIcon } from '~/components/shared/ProxyTypeIcons';
import { t } from '~/misc/i18n';

import s from './ProxyCard.module.scss';

function TypeBadge({ type }: { type: string }) {
  const Icon = getProxyTypeIcon(type);
  return (
    <span className={s.typeBadge}>
      {Icon ? <Icon size={12} aria-hidden /> : null}
      {type}
    </span>
  );
}

const { useCallback } = React;

export function getLatencyColor(number: number | undefined, httpsTest: boolean): string {
  if (typeof number !== 'number' || number <= 0) return '#909399';
  const good = httpsTest ? 800 : 200;
  const normal = httpsTest ? 1500 : 500;
  if (number < good) return '#67c23a';
  if (number < normal) return '#d4b75c';
  return '#e67f3c';
}

/** 代理组 / 提供商卡片的外壳 */
export function ProxyCard({ children }: { children: React.ReactNode }) {
  return <div className={s.card}>{children}</div>;
}

/** 卡片头部：名称 + 类型徽章 + 右侧延迟 / 测速 / 折叠箭头。整行点击折叠。 */
export function ProxyCardHeader({
  name,
  label,
  icon,
  type,
  isOpen,
  toggle,
  badges,
  latency,
  latencyColor,
  onTest,
  isTesting,
  extraActions,
  headerRef,
}: {
  name: string;
  /** 显示用的名称，缺省为 name；悬停提示始终是完整的 name */
  label?: string;
  icon?: React.ReactNode;
  type: string;
  isOpen: boolean;
  toggle: () => void;
  badges?: React.ReactNode;
  latency?: number;
  latencyColor?: string;
  onTest?: () => void;
  isTesting?: boolean;
  extraActions?: React.ReactNode;
  headerRef?: React.Ref<HTMLDivElement>;
}) {
  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        toggle();
      }
    },
    [toggle],
  );

  return (
    <div
      ref={headerRef}
      className={s.cardHeader}
      onClick={toggle}
      onKeyDown={handleKeyDown}
      role="button"
      tabIndex={0}
      aria-expanded={isOpen}
    >
      {icon ? (
        <span className={s.headerIcon} aria-hidden>
          {icon}
        </span>
      ) : null}
      <span className={s.name} title={name}>
        {label ?? name}
      </span>
      {type ? <TypeBadge type={type} /> : null}
      {badges}
      <span className={s.headerSpacer} />
      {/* oxlint-disable-next-line jsx-a11y/no-static-element-interactions, jsx-a11y/click-events-have-key-events */}
      <div className={s.headerActions} onClick={(e) => e.stopPropagation()}>
        {extraActions}
        {onTest ? (
          <button
            type="button"
            className={cx(s.iconAction, { [s.iconActionBusy]: isTesting })}
            onClick={onTest}
            title={t('Test Latency')}
            aria-label={t('Test Latency')}
            disabled={isTesting}
          >
            <Zap size={15} />
          </button>
        ) : null}
      </div>
      {typeof latency === 'number' && latency > 0 ? (
        <span className={s.headerLatency} style={{ color: latencyColor }}>
          {latency} ms
        </span>
      ) : null}
      <span className={cx(s.chevron, { [s.chevronOpen]: isOpen })} aria-hidden>
        <ChevronDown size={18} />
      </span>
    </div>
  );
}

/** 头部下方的可点击图标按钮（提供商卡片的「更新」等） */
export function ProxyCardAction({
  onClick,
  title,
  children,
  isBusy,
}: {
  onClick: () => void;
  title: string;
  children: React.ReactNode;
  isBusy?: boolean;
}) {
  return (
    <button
      type="button"
      className={cx(s.iconAction, { [s.iconActionBusy]: isBusy })}
      onClick={onClick}
      title={title}
      aria-label={title}
    >
      {children}
    </button>
  );
}

/** 状态行：当前选中的节点（链） */
export function ProxyCardNowRow({
  nowName,
  nowColor,
}: {
  nowName?: string | null;
  nowColor?: string;
}) {
  if (!nowName) return null;
  return (
    <div className={s.statusRow}>
      <span className={s.nowName} title={nowName}>
        <i className={s.nowDot} style={{ background: nowColor }} aria-hidden />
        {nowName}
      </span>
    </div>
  );
}
