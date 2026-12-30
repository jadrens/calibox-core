import cx from 'clsx';
import * as React from 'react';

import { Plus, X } from '~/components/shared/FeatherIcons';
import { t } from '~/misc/i18n';
import prettyBytes from '~/misc/pretty-bytes';
import { formatElapsed, getDateFnsLocale } from '~/modules/connections/utils';
import { FormattedConn } from '~/store/connections';

import s from './ConnectionDetailModal.module.scss';

type Props = {
  conn: FormattedConn | null;
  onAddRule: () => void;
  onRequestClose: () => void;
};

type DetailItem = { label: string; value: string };

function DetailGrid({ items }: { items: DetailItem[] }) {
  return (
    <div className={s.grid}>
      {items.map((item) => (
        <div key={item.label} className={s.item}>
          <span className={s.label}>{item.label}</span>
          <span className={s.value} title={item.value}>
            {item.value || '-'}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function ConnectionDetailModal({ conn, onAddRule, onRequestClose }: Props) {
  const items = React.useMemo<DetailItem[]>(() => {
    if (!conn) return [];
    const locale = getDateFnsLocale();
    // 顺序按「连接怎么走 → 流量 → 基础信息 → 地址与元数据」组织
    return [
      // 路由
      { label: t('c_host'), value: conn.host },
      { label: t('c_rule'), value: conn.rule },
      { label: t('c_node'), value: conn.chainNode },
      { label: t('c_full_chain'), value: conn.chainsFull },
      // 流量
      { label: t('c_dl'), value: prettyBytes(conn.download) },
      { label: t('c_ul'), value: prettyBytes(conn.upload) },
      {
        label: t('c_dl_speed'),
        value: `${prettyBytes(conn.downloadSpeedCurr ?? 0)}/s`,
      },
      {
        label: t('c_ul_speed'),
        value: `${prettyBytes(conn.uploadSpeedCurr ?? 0)}/s`,
      },
      // 基础信息
      { label: t('c_source'), value: conn.source },
      { label: t('c_type'), value: conn.type },
      { label: t('c_network'), value: conn.network.toUpperCase() },
      {
        label: t('c_time'),
        value: formatElapsed(conn.start, locale),
      },
      // 地址与元数据
      { label: t('c_destination'), value: `${conn.destinationIP}:${conn.destinationPort}` },
      { label: t('c_destination_ip'), value: conn.destinationIP },
      { label: t('c_sni'), value: conn.sniffHost },
      { label: t('c_process'), value: conn.process ?? '' },
      { label: t('c_source_port'), value: conn.sourcePort },
      { label: t('c_conn_id'), value: conn.id },
    ];
  }, [conn]);

  // 关闭时先播退出动画，播完再让父组件卸载；减弱动效时直接关
  const [closing, setClosing] = React.useState(false);
  const requestClose = React.useCallback(() => {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) onRequestClose();
    else setClosing(true);
  }, [onRequestClose]);
  const onAnimationEnd = (e: React.AnimationEvent<HTMLDivElement>) => {
    if (closing && e.target === e.currentTarget) onRequestClose();
  };

  // 打开时焦点进弹窗，卸载时还给打开前的元素（行被虚拟列表回收了就算了）
  const closeRef = React.useRef<HTMLButtonElement>(null);
  React.useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => {
      if (prev?.isConnected) prev.focus();
    };
  }, []);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') requestClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [requestClose]);

  return (
    <>
      <div className={cx(s.overlay, { [s.closing]: closing })} onClick={requestClose} aria-hidden />
      <div
        className={cx(s.panel, { [s.closing]: closing })}
        role="dialog"
        aria-modal="true"
        aria-label={t('conn_details')}
        onAnimationEnd={onAnimationEnd}
      >
        <div className={s.header}>
          <span className={s.headerTitle} title={conn?.host}>
            {conn?.host || t('conn_details')}
          </span>
          <button type="button" className={s.headerRuleBtn} onClick={onAddRule}>
            <Plus size={14} />
            <span>{t('route_rules_add_btn')}</span>
          </button>
          <button
            type="button"
            ref={closeRef}
            className={s.headerClose}
            onClick={requestClose}
            aria-label={t('close')}
          >
            <X size={15} />
          </button>
        </div>
        <div className={s.body}>
          <DetailGrid items={items} />
        </div>
      </div>
    </>
  );
}
