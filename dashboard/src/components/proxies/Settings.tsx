import * as React from 'react';

import { Palette, Speed } from '~/components/shared/FeatherIcons';
import { SegmentedControl } from '~/components/shared/SegmentedControl';
import Switch from '~/components/shared/SwitchThemed';
import { t } from '~/misc/i18n';
import {
  getProxySortDirection,
  getProxySortKey,
  LATENCY_TIMEOUT_PRESETS,
  nextProxySortBy,
  ProxiesAppConfig,
  PROXY_CARD_MIN_WIDTH_PRESETS,
  ProxySortKey,
  withCurrentTimeout,
} from '~/modules/proxies/utils';
import { useStoreActions } from '~/store/StateProvider';

import s from './Settings.module.scss';

const { useCallback, useMemo } = React;

type Props = {
  appConfig: ProxiesAppConfig;
};

function Row({ label, children }: { label: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className={s.row}>
      <span className={s.rowLabel}>{label}</span>
      <div className={s.rowControl}>{children}</div>
    </div>
  );
}

/** 单独一行、控件占满宽度（输入框、分段控件用） */
function StackedRow({ label, children }: { label: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className={s.stackedRow}>
      <span className={s.rowLabel}>{label}</span>
      {children}
    </div>
  );
}

function ClearableInput({
  value,
  placeholder,
  onChange,
  onClear,
  ariaLabel,
}: {
  value: string;
  placeholder?: string;
  onChange: (e: React.ChangeEvent<HTMLInputElement>) => void;
  onClear: () => void;
  ariaLabel: string;
}) {
  return (
    <div className={s.inputWrapper}>
      <input
        className={s.input}
        type="text"
        value={value}
        placeholder={placeholder}
        onChange={onChange}
        spellCheck={false}
        aria-label={ariaLabel}
      />
      {value ? (
        <button
          type="button"
          className={s.clearBtn}
          onClick={onClear}
          tabIndex={-1}
          aria-label="clear"
        >
          ×
        </button>
      ) : null}
    </div>
  );
}

export default function Settings({ appConfig }: Props) {
  const {
    app: { updateAppConfig },
  } = useStoreActions();

  const handleLatencyUrlChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => updateAppConfig('latencyTestUrl', e.target.value),
    [updateAppConfig],
  );
  const handleLatencyUrlClear = useCallback(
    () => updateAppConfig('latencyTestUrl', ''),
    [updateAppConfig],
  );

  const handleExpectedStatusChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) =>
      updateAppConfig('latencyTestExpectedStatus', e.target.value.trim()),
    [updateAppConfig],
  );
  const handleExpectedStatusClear = useCallback(
    () => updateAppConfig('latencyTestExpectedStatus', ''),
    [updateAppConfig],
  );

  const secondsOptions = useCallback(
    (presets: number[], current: number) =>
      withCurrentTimeout(presets, current).map((ms) => ({
        value: ms,
        label: t('secs', { n: Math.round(ms / 100) / 10 }),
      })),
    [],
  );

  const latencyTimeoutOptions = useMemo(
    () => secondsOptions(LATENCY_TIMEOUT_PRESETS, appConfig.latencyTestTimeout),
    [secondsOptions, appConfig.latencyTestTimeout],
  );

  const sortKey = getProxySortKey(appConfig.proxySortBy);
  const sortDirection = getProxySortDirection(appConfig.proxySortBy);
  const sortOptions = useMemo(() => {
    const arrow = sortDirection === 'Desc' ? ' ↓' : ' ↑';
    const withArrow = (key: ProxySortKey, text: string) =>
      key === sortKey && key !== 'Natural' ? `${text}${arrow}` : text;
    return [
      { value: 'Natural' as const, label: t('sort_natural'), title: t('order_natural') },
      { value: 'Name' as const, label: withArrow('Name', t('sort_name')) },
    ];
  }, [sortKey, sortDirection]);

  const nameLinesOptions = useMemo(
    () => [1, 2].map((n) => ({ value: n, label: t('n_lines', { n }) })),
    [],
  );
  const cardMinWidthOptions = useMemo(
    () =>
      PROXY_CARD_MIN_WIDTH_PRESETS.map((px) => ({
        value: px,
        label: px === 0 ? t('auto_width') : String(px),
      })),
    [],
  );

  const handleSortChange = useCallback(
    (key: ProxySortKey) =>
      updateAppConfig('proxySortBy', nextProxySortBy(appConfig.proxySortBy, key)),
    [appConfig.proxySortBy, updateAppConfig],
  );

  return (
    <div className={s.panel}>
      <p className={s.sectionTitle}>
        <Speed size={16} aria-hidden />
        {t('settings_latency')}
      </p>

      <StackedRow label={t('latency_test_url')}>
        <ClearableInput
          value={appConfig.latencyTestUrl}
          onChange={handleLatencyUrlChange}
          onClear={handleLatencyUrlClear}
          ariaLabel={t('latency_test_url')}
        />
      </StackedRow>

      <StackedRow label={t('latency_test_timeout')}>
        <SegmentedControl
          options={latencyTimeoutOptions}
          value={appConfig.latencyTestTimeout}
          onChange={(v) => updateAppConfig('latencyTestTimeout', v)}
          label={t('latency_test_timeout')}
        />
      </StackedRow>

      <StackedRow label={t('latency_test_expected_status')}>
        <ClearableInput
          value={appConfig.latencyTestExpectedStatus}
          placeholder="200/204"
          onChange={handleExpectedStatusChange}
          onClear={handleExpectedStatusClear}
          ariaLabel={t('latency_test_expected_status')}
        />
      </StackedRow>

      <hr className={s.divider} />
      <p className={s.sectionTitle}>
        <Palette size={16} aria-hidden />
        {t('settings_display')}
      </p>

      <StackedRow label={t('sort_in_grp')}>
        <SegmentedControl
          options={sortOptions}
          value={sortKey}
          onChange={handleSortChange}
          label={t('sort_in_grp')}
        />
      </StackedRow>

      <StackedRow label={t('proxy_name_lines')}>
        <SegmentedControl
          options={nameLinesOptions}
          value={appConfig.proxyNameLines}
          onChange={(v) => updateAppConfig('proxyNameLines', v)}
          label={t('proxy_name_lines')}
        />
      </StackedRow>

      <StackedRow label={t('proxy_card_min_width')}>
        <SegmentedControl
          options={cardMinWidthOptions}
          value={appConfig.proxyCardMinWidth}
          onChange={(v) => updateAppConfig('proxyCardMinWidth', v)}
          label={t('proxy_card_min_width')}
        />
      </StackedRow>

      <Row label={t('hide_unavail_proxies')}>
        <Switch
          name="hideUnavailableProxies"
          checked={appConfig.hideUnavailableProxies}
          onChange={(v: boolean) => updateAppConfig('hideUnavailableProxies', v)}
          aria-label={t('hide_unavail_proxies')}
        />
      </Row>

      <Row label={t('double_column_layout')}>
        <Switch
          name="proxiesLayout"
          checked={appConfig.proxiesLayout === 'double'}
          onChange={(v: boolean) => updateAppConfig('proxiesLayout', v ? 'double' : 'single')}
          aria-label={t('double_column_layout')}
        />
      </Row>
    </div>
  );
}
