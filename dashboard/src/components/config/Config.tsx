import cx from 'clsx';
import * as React from 'react';
import type { IconType } from 'react-icons';
import {
  MdAltRoute,
  MdCheck,
  MdContentCopy,
  MdDashboard,
  MdLan,
  MdOutlineDns,
  MdOutlineLanguage,
  MdOutlineMemory,
  MdOutlinePalette,
  MdOutlinePublic,
  MdOutlineSave,
  MdOutlineSearch,
  MdOutlineTouchApp,
  MdRefresh,
  MdRestartAlt,
  MdSpeed,
  MdTravelExplore,
  MdVpnLock,
} from 'react-icons/md';

import type { DnsRecord, RuntimeOverrideItem } from '~/api/configs';
import Button from '~/components/shared/Button';
import ConfirmModal from '~/components/shared/ConfirmModal';
import {
  Cpu,
  DownloadCloud,
  History,
  LogOut,
  Monitor,
  RefreshCw,
  RotateCw,
  Settings,
  Tool,
  Trash2,
} from '~/components/shared/FeatherIcons';
import Input from '~/components/shared/Input';
import { MODE_ICONS } from '~/components/shared/LevelIcons';
import {
  HeaderSearch,
  HeaderTab,
  HeaderTabs,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import { SegmentedControl, SegmentedOption } from '~/components/shared/SegmentedControl';
import Switch from '~/components/shared/SwitchThemed';
import { THEME_ICONS } from '~/components/shared/ThemeIcons';
import { LANGS, t } from '~/misc/i18n';
import { useConfigPage } from '~/modules/config/hooks';
import {
  DNS_CACHE_ALGO_OPTIONS,
  DNS_FAKEIP_MODE_OPTIONS,
  DNS_MODE_OPTIONS,
  DNS_PREFER_OPTIONS,
  DNS_RECORD_TYPES,
  FIND_PROCESS_OPTIONS,
  formatDnsRcode,
  formatDnsType,
  formatOverrideCategory,
  formatOverrideKeyLabel,
  formatOverrideTimestamp,
  formatOverrideValue,
  getBackendContent,
  LOG_LEVEL_OPTIONS,
  MODE_OPTIONS,
  parseListInput,
  PORT_FIELDS,
  SelectOption,
  TUN_FORWARD_ICMP_PRESETS,
  TUN_STACK_OPTIONS,
} from '~/modules/config/utils';
import { ACCENTS, switchAccent, switchLang, switchTheme, THEMES } from '~/store/app';
import { toast } from '~/store/toast';
import { ClashGeneralConfig, DispatchFn } from '~/store/types';
import { ClashAPIConfig } from '~/types';

import s0 from './Config.module.scss';

const CATEGORIES = ['general', 'tun', 'dns', 'overrides', 'ops', 'panel'] as const;
type ConfigCategory = (typeof CATEGORIES)[number];

function copyText(raw: string) {
  if (!raw || typeof navigator === 'undefined' || !navigator.clipboard) return;
  void navigator.clipboard.writeText(raw).then(() => {
    toast('success', t('copied_to_clipboard', { value: raw.slice(0, 48) }));
  });
}

function toSegments(
  options: SelectOption[],
  icons?: Record<string, IconType>,
): SegmentedOption<string>[] {
  return options.map(([value, label]) => {
    const Icon = icons?.[value.toLowerCase()];
    return {
      value,
      label: Icon ? (
        <span className={s0.segLabel}>
          <Icon size={16} aria-hidden />
          {label}
        </span>
      ) : (
        label
      ),
    };
  });
}

function OverrideBadge({
  overrideKey,
  overriddenMap,
  disabled,
  onReset,
}: {
  overrideKey?: string;
  overriddenMap?: Map<string, RuntimeOverrideItem>;
  disabled?: boolean;
  onReset?: (key: string) => void;
}) {
  if (!overrideKey || !overriddenMap || !onReset) return null;
  const item = overriddenMap.get(overrideKey);
  if (!item) return null;
  const baseHint =
    item.base_value !== undefined
      ? ` (${t('persist_base_label')}: ${formatOverrideValue(item.base_value)})`
      : '';
  return (
    <button
      type="button"
      className={s0.overrideInlinePill}
      disabled={disabled}
      title={`${t('persist_reset_one')}: ${overrideKey}${baseHint}`}
      onClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
        onReset(overrideKey);
      }}
    >
      <span>{t('persist_overridden_badge')}</span>
      <span aria-hidden>×</span>
    </button>
  );
}

function ToggleItem({
  icon,
  label,
  name,
  checked,
  disabled,
  overrideKey,
  overriddenMap,
  onResetOverride,
  onChange,
}: {
  icon?: React.ReactNode;
  label: string;
  name?: string;
  checked?: boolean;
  disabled?: boolean;
  overrideKey?: string;
  overriddenMap?: Map<string, RuntimeOverrideItem>;
  onResetOverride?: (key: string) => void;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className={s0.toggleItemWrap}>
      <label className={s0.toggleItem}>
        <span className={s0.toggleLabel}>
          {icon}
          {label}
        </span>
        <Switch name={name} checked={checked} disabled={disabled} onChange={onChange} />
      </label>
      <OverrideBadge
        overrideKey={overrideKey}
        overriddenMap={overriddenMap}
        disabled={disabled}
        onReset={onResetOverride}
      />
    </div>
  );
}

function InfoItem({ label, value }: { label: string; value?: string | number | boolean | null }) {
  if (value === undefined || value === null || value === '') return null;
  const display = typeof value === 'boolean' ? (value ? t('on') : t('off')) : String(value);
  const canCopy = typeof value !== 'boolean';
  return (
    <button
      type="button"
      className={cx(s0.infoItem, { [s0.infoItemCopyable]: canCopy })}
      onClick={canCopy ? () => copyText(display) : undefined}
      title={canCopy ? `${display} — ${t('click_to_copy')}` : display}
    >
      <span className={s0.infoLabelRow}>
        <span className={s0.infoLabel}>{label}</span>
        {canCopy ? <MdContentCopy size={12} className={s0.copyHintIcon} aria-hidden /> : null}
      </span>
      <span className={s0.infoValue}>{display}</span>
    </button>
  );
}

function EditableTextField({
  label,
  value,
  placeholder,
  disabled,
  inputType = 'text',
  overrideKey,
  overriddenMap,
  onResetOverride,
  onSave,
}: {
  label: string;
  value: string;
  placeholder?: string;
  disabled?: boolean;
  inputType?: 'text' | 'number';
  overrideKey?: string;
  overriddenMap?: Map<string, RuntimeOverrideItem>;
  onResetOverride?: (key: string) => void;
  onSave: (draft: string) => Promise<boolean> | boolean | void;
}) {
  const [draft, setDraft] = React.useState(value);
  const [focused, setFocused] = React.useState(false);

  React.useEffect(() => {
    if (!focused) {
      setDraft(value);
    }
  }, [focused, value]);

  const dirty = draft.trim() !== value.trim();

  const submit = async () => {
    if (!dirty || disabled) return;
    const ok = await onSave(draft.trim());
    if (ok === false) {
      setDraft(value);
    }
  };

  return (
    <div className={cx(s0.editFieldBox, { [s0.editFieldDirty]: dirty })}>
      <div className={s0.editFieldHeader}>
        <span className={s0.editFieldLabelWrap}>
          <span className={s0.infoLabel}>{label}</span>
          <OverrideBadge
            overrideKey={overrideKey}
            overriddenMap={overriddenMap}
            disabled={disabled}
            onReset={onResetOverride}
          />
        </span>
        {dirty ? (
          <div className={s0.editFieldActions}>
            <button
              type="button"
              className={cx(s0.miniBtn, s0.miniBtnPrimary)}
              disabled={disabled}
              onClick={() => void submit()}
            >
              {t('apply')}
            </button>
            <button
              type="button"
              className={s0.miniBtn}
              disabled={disabled}
              onClick={() => setDraft(value)}
            >
              {t('cancel')}
            </button>
          </div>
        ) : null}
      </div>
      <input
        type={inputType}
        className={s0.editInput}
        value={draft}
        placeholder={placeholder}
        disabled={disabled}
        aria-label={label}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onChange={(e) => setDraft(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            void submit();
          } else if (e.key === 'Escape') {
            setDraft(value);
          }
        }}
      />
    </div>
  );
}

function DnsRecordList({ title, records }: { title: string; records?: DnsRecord[] }) {
  if (!records || records.length === 0) return null;
  return (
    <div className={s0.dnsRecordsSection}>
      <div className={s0.dnsRecordsTitle}>{title}</div>
      <div className={s0.dnsRecordsTable}>
        {records.map((rec, i) => (
          <button
            type="button"
            key={`${rec.name}-${rec.type}-${rec.data}-${i}`}
            className={s0.dnsRecordRow}
            onClick={() => copyText(rec.data)}
            title={`${rec.data} — ${t('click_to_copy')}`}
          >
            <span className={s0.dnsRecordName}>{rec.name}</span>
            <span className={s0.dnsRecordType}>{formatDnsType(rec.type)}</span>
            <span className={s0.dnsRecordTtl}>{rec.TTL}s</span>
            <span className={s0.dnsRecordData}>{rec.data}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

const ARROW_STEPS: Record<string, number> = {
  ArrowRight: 1,
  ArrowDown: 1,
  ArrowLeft: -1,
  ArrowUp: -1,
};

function AccentSwatches({
  accent,
  onChange,
}: {
  accent: string;
  onChange: (name: string) => void;
}) {
  const groupRef = React.useRef<HTMLDivElement>(null);
  const current = Math.max(
    0,
    ACCENTS.findIndex((a) => a.name === accent),
  );

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    const step = ARROW_STEPS[e.key];
    if (!step) return;
    e.preventDefault();
    const next = (current + step + ACCENTS.length) % ACCENTS.length;
    onChange(ACCENTS[next].name);
    groupRef.current?.querySelectorAll<HTMLButtonElement>('[role="radio"]')[next]?.focus();
  };

  return (
    // oxlint-disable-next-line jsx-a11y/interactive-supports-focus
    <div
      ref={groupRef}
      className={s0.swatches}
      role="radiogroup"
      aria-label={t('accent_color')}
      onKeyDown={onKeyDown}
    >
      {ACCENTS.map(({ name, color }, i) => {
        const selected = accent === name;
        return (
          <button
            key={name}
            type="button"
            role="radio"
            aria-checked={selected}
            tabIndex={i === current ? 0 : -1}
            aria-label={t(`accent_${name}`)}
            title={t(`accent_${name}`)}
            className={cx(s0.swatch, { [s0.swatchSelected]: selected })}
            style={{ '--swatch': color } as React.CSSProperties}
            onClick={() => onChange(name)}
          >
            <MdCheck size={18} className={s0.swatchCheck} aria-hidden />
          </button>
        );
      })}
    </div>
  );
}

type Props = {
  dispatch: DispatchFn;
  configs: ClashGeneralConfig;
  apiConfig: ClashAPIConfig;
  theme: string;
  accent: string;
  lang: string;
};

export default function Config({ dispatch, configs, apiConfig, theme, accent, lang }: Props) {
  const {
    configState,
    overridesData,
    overriddenMap,
    isMutatingOverrides,
    refreshOverrides,
    handleTogglePersistConfig,
    handleResetOverride,
    handleClearOverrides,
    openAPIConfigModal,
    handlePatchConfig,
    handlePatchStats,
    handleToggleTun,
    isTogglingTun,
    handlePatchTun,
    isPatchingTun,
    handlePatchDns,
    isPatchingDns,
    handleManagementAction,
    runningAction,
    handleUpgradeCore,
    isUpgradingCore,
    handleUpgradeUI,
    isUpgradingUI,
    versionQuery: { data: version },
    dnsQueryName,
    setDnsQueryName,
    dnsQueryType,
    setDnsQueryType,
    dnsQueryLoading,
    dnsQueryResult,
    dnsQueryError,
    handleDnsQuery,
  } = useConfigPage({
    apiConfig,
    configs,
    dispatch,
  });

  const [category, setCategory] = React.useState<ConfigCategory>('general');
  const [searchQuery, setSearchQuery] = React.useState('');
  const [confirmClearOpen, setConfirmClearOpen] = React.useState(false);

  const activePorts = PORT_FIELDS.filter(
    (f) => typeof configState[f.key] === 'number' && (configState[f.key] as number) > 0,
  );
  const dns = configState.dns;
  const tun = configState.tun;

  const persistEnabled = Boolean(
    overridesData?.persist_enabled ?? configState['persist-runtime-config'],
  );
  const overrideItems = overridesData?.items ?? [];
  const overridesCount = overridesData?.count ?? configState['persisted-overrides-count'] ?? 0;

  const normalizedQuery = searchQuery.trim().toLowerCase();

  // 搜索跨所有分类；没有搜索词时只显示当前分类
  const cardVisible = (cardCat: ConfigCategory, keywords: string) =>
    normalizedQuery ? keywords.toLowerCase().includes(normalizedQuery) : category === cardCat;

  const overrideKeysJoined = overrideItems
    .map((it) => `${it.key} ${formatOverrideKeyLabel(it.key)}`)
    .join(' ');

  const showGeneral = cardVisible(
    'general',
    `general mode rule global direct find-process log-level sniffing sniffer unified-delay 常规 路由模式 进程 日志 嗅探 统一延迟 ${t('general')}`,
  );
  const showListen = cardVisible(
    'general',
    `allow-lan lan port mixed-port socks-port bind interface listen 局域网 端口 监听 网卡 ${t('config_listen')} ${t('allow_lan')}`,
  );
  const showStats = cardVisible(
    'general',
    `stats stat.db traffic persist connections apps users 流量统计 ${t('config_stats')} ${t('stats_persist')}`,
  );
  const showPersistence = cardVisible(
    'overrides',
    `persist runtime config.db overrides saved restore default 永久保存 持久化 覆盖项 恢复默认 ${t('persist_title')} ${overrideKeysJoined}`,
  );
  const showDnsSettings =
    Boolean(dns) &&
    cardVisible(
      'dns',
      `dns mode nameserver ns base-ns proxy-ns update-ns fake-ip redir-host ipv6 hijack cache lru lfu prefer 域名 解析 缓存 劫持 ${t('config_dns')}`,
    );
  const showDnsQuery = cardVisible(
    'dns',
    `dns query lookup debug record 域名 解析 查询 调试 ${t('config_dns_query')}`,
  );
  const showTun = cardVisible(
    'tun',
    `tun stack mixed smoltcp system mtu forward-icmp auto-route auto-redirect strict-route endpoint-independent-nat fullcone interface 网卡 协议栈 路由 ${t('tun_mode')}`,
  );
  const showManagement = cardVisible(
    'ops',
    `management upgrade core ui dashboard reload config geo geoip geosite flush fakeip dns restart 运维 升级 更新 重载 重启 清空缓存 ${t('management')}`,
  );
  const showAppearance = cardVisible(
    'panel',
    `appearance theme light dark black auto accent color language zh en 外观 主题 浅色 深色 纯黑 强调色 语言 中文 ${t('appearance')}`,
  );
  const showBackend = cardVisible(
    'panel',
    `dashboard backend controller secret switch 面板 后端 控制器 切换 ${apiConfig?.baseURL ?? ''} ${t('dashboard')}`,
  );

  const anyVisible =
    showGeneral ||
    showListen ||
    showStats ||
    showPersistence ||
    showDnsSettings ||
    showDnsQuery ||
    showTun ||
    showManagement ||
    showAppearance ||
    showBackend;

  const selectCategory = (next: ConfigCategory) => {
    setCategory(next);
    setSearchQuery('');
  };

  return (
    <div data-lang={lang}>
      <PageHeader>
        <HeaderTitle>{t('Config')}</HeaderTitle>

        <HeaderTabs label={t('Config')}>
          {CATEGORIES.map((name) => (
            <HeaderTab
              key={name}
              active={!normalizedQuery && category === name}
              label={t(`config_tab_${name}`)}
              count={name === 'overrides' && overridesCount > 0 ? overridesCount : undefined}
              onClick={() => selectCategory(name)}
            />
          ))}
        </HeaderTabs>

        <HeaderSearch
          value={searchQuery}
          onChange={setSearchQuery}
          placeholder={t('search_configs_placeholder')}
        />
      </PageHeader>

      <div className={s0.root}>
        {!anyVisible ? <div className={s0.emptySearch}>{t('config_search_empty')}</div> : null}

        {/* Runtime controls supported by calibox-core PATCH /configs */}
        {showGeneral ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <Settings size={20} />
              {t('general')}
            </div>

            <div className={s0.sectionWrap}>
              <div>
                <div className={s0.label}>
                  <MdAltRoute size={16} aria-hidden />
                  {t('mode')}
                  <OverrideBadge
                    overrideKey="mode"
                    overriddenMap={overriddenMap}
                    disabled={isMutatingOverrides}
                    onReset={(k) => void handleResetOverride(k)}
                  />
                </div>
                <SegmentedControl
                  className={s0.segmentFit}
                  options={toSegments(
                    configState['mode-list']
                      ? configState['mode-list'].map((value) => [value, value])
                      : MODE_OPTIONS,
                    MODE_ICONS,
                  )}
                  value={
                    configState['mode-list']
                      ? configState.mode
                      : (configState.mode ?? 'rule').toLowerCase()
                  }
                  onChange={(value) => handlePatchConfig({ name: 'mode', value })}
                  label={t('mode')}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <Cpu size={16} aria-hidden />
                  {t('find_process')}
                  <OverrideBadge
                    overrideKey="find-process"
                    overriddenMap={overriddenMap}
                    disabled={isMutatingOverrides}
                    onReset={(k) => void handleResetOverride(k)}
                  />
                </div>
                <SegmentedControl
                  className={s0.segmentFit}
                  options={toSegments(FIND_PROCESS_OPTIONS)}
                  value={(configState['find-process'] ?? 'on-demand').toLowerCase()}
                  onChange={(value) => handlePatchConfig({ name: 'find-process', value })}
                  label={t('find_process')}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdOutlineMemory size={16} aria-hidden />
                  {t('log_level')}
                  <OverrideBadge
                    overrideKey="log-level"
                    overriddenMap={overriddenMap}
                    disabled={isMutatingOverrides}
                    onReset={(k) => void handleResetOverride(k)}
                  />
                </div>
                <SegmentedControl
                  className={s0.segmentFit}
                  options={toSegments(LOG_LEVEL_OPTIONS)}
                  value={(configState['log-level'] ?? 'info').toLowerCase()}
                  onChange={(value) => handlePatchConfig({ name: 'log-level', value })}
                  label={t('log_level')}
                />
              </div>
            </div>

            <div className={s0.toggles}>
              <ToggleItem
                icon={<MdTravelExplore size={18} aria-hidden />}
                label={t('tls_sniffing')}
                name="sniffing"
                checked={Boolean(configState.sniffing)}
                overrideKey="sniffing"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchConfig({ name: 'sniffing', value })}
              />
              <ToggleItem
                icon={<MdSpeed size={18} aria-hidden />}
                label={t('unified_delay')}
                name="unified-delay"
                checked={Boolean(configState['unified-delay'])}
                overrideKey="unified-delay"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchConfig({ name: 'unified-delay', value })}
              />
            </div>
          </div>
        ) : null}

        {/* LAN access & ports */}
        {showListen ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <MdLan size={20} />
              {t('config_listen')}
            </div>
            <div className={s0.toggles}>
              {configState['allow-lan'] !== undefined ? (
                <ToggleItem
                  icon={<MdLan size={18} aria-hidden />}
                  label={t('allow_lan')}
                  name="allow-lan"
                  checked={configState['allow-lan']}
                  overrideKey="allow-lan"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onChange={(value) => handlePatchConfig({ name: 'allow-lan', value })}
                />
              ) : null}
            </div>
            <div className={s0.infoGrid}>
              {activePorts.map((f) => (
                <InfoItem key={f.key} label={f.label} value={configState[f.key]} />
              ))}
            </div>
          </div>
        ) : null}

        {/* Traffic statistics */}
        {showStats ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <MdSpeed size={20} />
              {t('config_stats')}
            </div>
            <div className={s0.toggles}>
              <ToggleItem
                icon={<MdOutlineMemory size={18} aria-hidden />}
                label={t('stats_persist')}
                name="stats-persist"
                checked={Boolean(configState.stats?.persist)}
                overrideKey="stats.persist"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchStats('persist', value)}
              />
              <ToggleItem
                icon={<History size={18} />}
                label={t('stats_history')}
                name="stats-history"
                checked={Boolean(configState.stats?.history)}
                overrideKey="stats.history"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchStats('history', value)}
              />
              <ToggleItem
                icon={<MdAltRoute size={18} aria-hidden />}
                label={t('stats_connections')}
                name="stats-connections"
                checked={configState.stats ? Boolean(configState.stats.connections) : true}
                overrideKey="stats.connections"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchStats('connections', value)}
              />
              <ToggleItem
                icon={<Cpu size={18} />}
                label={t('stats_apps')}
                name="stats-apps"
                checked={configState.stats ? Boolean(configState.stats.apps) : true}
                overrideKey="stats.apps"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchStats('apps', value)}
              />
              <ToggleItem
                icon={<MdOutlineTouchApp size={18} aria-hidden />}
                label={t('stats_users')}
                name="stats-users"
                checked={Boolean(configState.stats?.users)}
                overrideKey="stats.users"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={(value) => handlePatchStats('users', value)}
              />
            </div>
          </div>
        ) : null}

        {/* TUN */}
        {showTun ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <MdVpnLock size={20} />
              {t('tun_mode')}
            </div>
            <div className={s0.toggles}>
              <ToggleItem
                icon={<MdVpnLock size={18} aria-hidden />}
                label={t('config_tun_enable')}
                name="tun"
                checked={Boolean(configState.tun?.enable)}
                disabled={isTogglingTun}
                overrideKey="tun.enable"
                overriddenMap={overriddenMap}
                onResetOverride={(k) => void handleResetOverride(k)}
                onChange={handleToggleTun}
              />
            </div>
            {tun ? (
              <div className={s0.infoGrid}>
                <InfoItem label={t('tun_device')} value={tun.device} />
                <InfoItem label={t('tun_addresses')} value={tun.addresses?.join(', ')} />
              </div>
            ) : null}

            {tun ? (
              <div className={s0.subDivider}>
                <div className={s0.sectionWrap}>
                  <div>
                    <div className={s0.label}>
                      {t('tun_stack')}
                      <OverrideBadge
                        overrideKey="tun.stack"
                        overriddenMap={overriddenMap}
                        disabled={isPatchingTun || isTogglingTun || isMutatingOverrides}
                        onReset={(k) => void handleResetOverride(k)}
                      />
                    </div>
                    <SegmentedControl
                      className={s0.segmentFit}
                      options={toSegments(TUN_STACK_OPTIONS)}
                      value={(tun.stack ?? 'smoltcp').toLowerCase()}
                      onChange={(value) => void handlePatchTun({ stack: value })}
                      label={t('tun_stack')}
                    />
                  </div>

                  <div>
                    <div className={s0.label}>
                      {t('tun_forward_icmp')}
                      <OverrideBadge
                        overrideKey="tun.forward-icmp"
                        overriddenMap={overriddenMap}
                        disabled={isPatchingTun || isTogglingTun || isMutatingOverrides}
                        onReset={(k) => void handleResetOverride(k)}
                      />
                    </div>
                    <SegmentedControl
                      className={s0.segmentFit}
                      options={toSegments(
                        TUN_FORWARD_ICMP_PRESETS.some(
                          ([v]) => v === (tun['forward-icmp'] ?? 'blackhole').toLowerCase(),
                        )
                          ? TUN_FORWARD_ICMP_PRESETS
                          : [
                              ...TUN_FORWARD_ICMP_PRESETS,
                              [tun['forward-icmp'] ?? 'custom', tun['forward-icmp'] ?? 'custom'],
                            ],
                      )}
                      value={
                        TUN_FORWARD_ICMP_PRESETS.some(
                          ([v]) => v === (tun['forward-icmp'] ?? 'blackhole').toLowerCase(),
                        )
                          ? (tun['forward-icmp'] ?? 'blackhole').toLowerCase()
                          : (tun['forward-icmp'] ?? 'blackhole')
                      }
                      onChange={(value) => void handlePatchTun({ 'forward-icmp': value })}
                      label={t('tun_forward_icmp')}
                    />
                  </div>
                </div>

                <div className={s0.toggles}>
                  <ToggleItem
                    label={t('tun_auto_route')}
                    name="tun-auto-route"
                    checked={Boolean(tun['auto-route'])}
                    disabled={isPatchingTun || isTogglingTun}
                    overrideKey="tun.auto-route"
                    overriddenMap={overriddenMap}
                    onResetOverride={(k) => void handleResetOverride(k)}
                    onChange={(value) => void handlePatchTun({ 'auto-route': value })}
                  />
                  <ToggleItem
                    label={t('tun_auto_redirect')}
                    name="tun-auto-redirect"
                    checked={Boolean(tun['auto-redirect'])}
                    disabled={isPatchingTun || isTogglingTun}
                    overrideKey="tun.auto-redirect"
                    overriddenMap={overriddenMap}
                    onResetOverride={(k) => void handleResetOverride(k)}
                    onChange={(value) => void handlePatchTun({ 'auto-redirect': value })}
                  />
                  <ToggleItem
                    label={t('tun_strict_route')}
                    name="tun-strict-route"
                    checked={Boolean(tun['strict-route'])}
                    disabled={isPatchingTun || isTogglingTun}
                    overrideKey="tun.strict-route"
                    overriddenMap={overriddenMap}
                    onResetOverride={(k) => void handleResetOverride(k)}
                    onChange={(value) => void handlePatchTun({ 'strict-route': value })}
                  />
                  <ToggleItem
                    label={t('tun_fullcone')}
                    name="tun-fullcone"
                    checked={Boolean(tun['endpoint-independent-nat'])}
                    disabled={isPatchingTun || isTogglingTun}
                    overrideKey="tun.endpoint-independent-nat"
                    overriddenMap={overriddenMap}
                    onResetOverride={(k) => void handleResetOverride(k)}
                    onChange={(value) => void handlePatchTun({ 'endpoint-independent-nat': value })}
                  />
                </div>

                <div className={s0.editFieldsGrid}>
                  <EditableTextField
                    label={t('tun_mtu')}
                    inputType="number"
                    value={String(tun.mtu ?? 1500)}
                    placeholder="1500"
                    disabled={isPatchingTun || isTogglingTun}
                    overrideKey="tun.mtu"
                    overriddenMap={overriddenMap}
                    onResetOverride={(k) => void handleResetOverride(k)}
                    onSave={(draft) => {
                      const mtu = Number.parseInt(draft, 10);
                      if (!Number.isFinite(mtu) || mtu < 576 || mtu > 65535) return false;
                      return handlePatchTun({ mtu });
                    }}
                  />
                  <EditableTextField
                    label={t('tun_forward_icmp_input')}
                    value={tun['forward-icmp'] ?? 'blackhole'}
                    placeholder="blackhole | local | proxy | direct | eth0"
                    disabled={isPatchingTun || isTogglingTun}
                    overrideKey="tun.forward-icmp"
                    overriddenMap={overriddenMap}
                    onResetOverride={(k) => void handleResetOverride(k)}
                    onSave={(draft) => handlePatchTun({ 'forward-icmp': draft })}
                  />
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        {/* DNS settings */}
        {showDnsSettings && dns ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <MdOutlineDns size={20} />
              {t('config_dns')}
            </div>
            <div className={s0.stack}>
              <div className={s0.sectionWrap}>
                <div>
                  <div className={s0.label}>
                    {t('dns_mode')}
                    <OverrideBadge
                      overrideKey="dns.mode"
                      overriddenMap={overriddenMap}
                      disabled={isPatchingDns || isMutatingOverrides}
                      onReset={(k) => void handleResetOverride(k)}
                    />
                  </div>
                  <SegmentedControl
                    className={s0.segmentFit}
                    options={toSegments(DNS_MODE_OPTIONS)}
                    value={(dns.mode ?? 'fake-ip').toLowerCase()}
                    onChange={(value) => void handlePatchDns({ mode: value })}
                    label={t('dns_mode')}
                  />
                </div>

                <div>
                  <div className={s0.label}>
                    {t('dns_prefer')}
                    <OverrideBadge
                      overrideKey="dns.prefer"
                      overriddenMap={overriddenMap}
                      disabled={isPatchingDns || isMutatingOverrides}
                      onReset={(k) => void handleResetOverride(k)}
                    />
                  </div>
                  <SegmentedControl
                    className={s0.segmentFit}
                    options={toSegments(DNS_PREFER_OPTIONS)}
                    value={(dns.prefer ?? 'default').toLowerCase()}
                    onChange={(value) =>
                      void handlePatchDns({ prefer: value as 'default' | 'ipv4' | 'ipv6' })
                    }
                    label={t('dns_prefer')}
                  />
                </div>

                <div>
                  <div className={s0.label}>
                    {t('dns_cache_algo')}
                    <OverrideBadge
                      overrideKey="dns.cache.algorithm"
                      overriddenMap={overriddenMap}
                      disabled={isPatchingDns || isMutatingOverrides}
                      onReset={(k) => void handleResetOverride(k)}
                    />
                  </div>
                  <SegmentedControl
                    className={s0.segmentFit}
                    options={toSegments(DNS_CACHE_ALGO_OPTIONS)}
                    value={(dns.cache?.algorithm ?? 'reject').toLowerCase()}
                    onChange={(value) => void handlePatchDns({ cache: { algorithm: value } })}
                    label={t('dns_cache_algo')}
                  />
                </div>

                {dns['fake-ip'] ? (
                  <div>
                    <div className={s0.label}>
                      {t('dns_fakeip_mode')}
                      <OverrideBadge
                        overrideKey="dns.fake-ip.mode"
                        overriddenMap={overriddenMap}
                        disabled={isPatchingDns || isMutatingOverrides}
                        onReset={(k) => void handleResetOverride(k)}
                      />
                    </div>
                    <SegmentedControl
                      className={s0.segmentFit}
                      options={toSegments(DNS_FAKEIP_MODE_OPTIONS)}
                      value={(dns['fake-ip'].mode ?? 'random').toLowerCase()}
                      onChange={(value) => void handlePatchDns({ 'fake-ip': { mode: value } })}
                      label={t('dns_fakeip_mode')}
                    />
                  </div>
                ) : null}
              </div>

              <div className={s0.toggles}>
                <ToggleItem
                  label={t('dns_server_enable')}
                  name="dns-enable"
                  checked={dns.enable !== false}
                  disabled={isPatchingDns}
                  overrideKey="dns.enable"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onChange={(value) => void handlePatchDns({ enable: value })}
                />
                <ToggleItem
                  label="IPv6"
                  name="dns-ipv6"
                  checked={Boolean(dns.ipv6)}
                  disabled={isPatchingDns}
                  overrideKey="dns.ipv6"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onChange={(value) => void handlePatchDns({ ipv6: value })}
                />
                <ToggleItem
                  label={t('dns_hijack')}
                  name="dns-hijack"
                  checked={Boolean(dns['dns-hijack'])}
                  disabled={isPatchingDns}
                  overrideKey="dns.dns-hijack"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onChange={(value) => void handlePatchDns({ 'dns-hijack': value })}
                />
              </div>

              <div className={s0.editFieldsGrid}>
                <EditableTextField
                  label={t('dns_nameservers')}
                  value={dns.ns?.join(', ') ?? ''}
                  placeholder="udp://223.5.5.5, https://1.1.1.1/dns-query"
                  disabled={isPatchingDns}
                  overrideKey="dns.ns"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onSave={(draft) => handlePatchDns({ ns: parseListInput(draft) })}
                />
                <EditableTextField
                  label={t('dns_base_ns')}
                  value={dns['base-ns']?.join(', ') ?? ''}
                  placeholder="udp://223.5.5.5"
                  disabled={isPatchingDns}
                  overrideKey="dns.base-ns"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onSave={(draft) => handlePatchDns({ 'base-ns': parseListInput(draft) })}
                />
                <EditableTextField
                  label={t('dns_proxy_ns')}
                  value={dns['proxy-ns']?.join(', ') ?? ''}
                  placeholder="tls://223.5.5.5"
                  disabled={isPatchingDns}
                  overrideKey="dns.proxy-ns"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onSave={(draft) => handlePatchDns({ 'proxy-ns': parseListInput(draft) })}
                />
                <EditableTextField
                  label={t('dns_update_ns')}
                  value={dns['update-ns']?.join(', ') ?? ''}
                  placeholder="udp://223.5.5.5"
                  disabled={isPatchingDns}
                  overrideKey="dns.update-ns"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onSave={(draft) => handlePatchDns({ 'update-ns': parseListInput(draft) })}
                />
                <EditableTextField
                  label={t('dns_fakeip_v4')}
                  value={dns['fake-ip']?.['ipv4-range']?.join(', ') ?? ''}
                  placeholder="198.18.0.0/15"
                  disabled={isPatchingDns}
                  overrideKey="dns.fake-ip.ipv4-range"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onSave={(draft) =>
                    handlePatchDns({ 'fake-ip': { 'ipv4-range': parseListInput(draft) } })
                  }
                />
                <EditableTextField
                  label={t('dns_fakeip_v6')}
                  value={dns['fake-ip']?.['ipv6-range']?.join(', ') ?? ''}
                  placeholder="2001:2::/64"
                  disabled={isPatchingDns || !dns.ipv6}
                  overrideKey="dns.fake-ip.ipv6-range"
                  overriddenMap={overriddenMap}
                  onResetOverride={(k) => void handleResetOverride(k)}
                  onSave={(draft) =>
                    handlePatchDns({ 'fake-ip': { 'ipv6-range': parseListInput(draft) } })
                  }
                />
              </div>
            </div>
          </div>
        ) : null}

        {/* DNS lookup */}
        {showDnsQuery ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <MdOutlineSearch size={20} />
              {t('config_dns_query')}
            </div>
            <form className={s0.dnsForm} onSubmit={handleDnsQuery}>
              <div className={s0.dnsInputWrap}>
                <Input
                  name="dns-query-name"
                  placeholder={t('dns_query_placeholder')}
                  value={dnsQueryName}
                  onChange={(e) => setDnsQueryName(e.target.value)}
                />
              </div>
              <SegmentedControl
                className={s0.segmentFit}
                options={toSegments(DNS_RECORD_TYPES)}
                value={dnsQueryType}
                onChange={setDnsQueryType}
                label={t('dns_record_type')}
              />
              <Button
                start={<MdOutlineSearch size={16} />}
                label={t('dns_query_btn')}
                isLoading={dnsQueryLoading}
                disabled={!dnsQueryName.trim() || dnsQueryLoading}
                onClick={() => handleDnsQuery()}
              />
            </form>

            {dnsQueryError ? <div className={s0.dnsError}>{dnsQueryError}</div> : null}

            {dnsQueryResult ? (
              <div className={s0.dnsResultBox}>
                <div className={s0.dnsStatusLine}>
                  <span className={s0.dnsRcode}>{formatDnsRcode(dnsQueryResult.Status)}</span>
                  <span className={s0.dnsFlags}>
                    {[
                      dnsQueryResult.RD ? 'RD' : null,
                      dnsQueryResult.RA ? 'RA' : null,
                      dnsQueryResult.AD ? 'AD' : null,
                      dnsQueryResult.TC ? 'TC' : null,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </span>
                </div>
                <DnsRecordList title="Answer" records={dnsQueryResult.Answer} />
                <DnsRecordList title="Authority" records={dnsQueryResult.Authority} />
                <DnsRecordList title="Additional" records={dnsQueryResult.Additional} />
                {!dnsQueryResult.Answer?.length &&
                !dnsQueryResult.Authority?.length &&
                !dnsQueryResult.Additional?.length ? (
                  <div className={s0.dnsNoRecords}>{t('dns_no_records')}</div>
                ) : null}
              </div>
            ) : null}
          </div>
        ) : null}

        {/* Runtime Persistence & Saved Overrides (config.db) */}
        {showPersistence ? (
          <div className={cx(s0.card, s0.persistCard)}>
            <div className={s0.sectionTitleRow}>
              <div className={s0.sectionTitle}>
                <MdOutlineSave size={21} />
                {t('persist_title')}
              </div>
              <div className={s0.persistHeaderBadges}>
                <span
                  className={cx(s0.statusPill, {
                    [s0.statusPillActive]: persistEnabled,
                  })}
                >
                  {persistEnabled ? t('persist_status_on') : t('persist_status_off')}
                </span>
                {overridesData ? (
                  <span className={s0.statusPillMuted}>
                    {overridesData.yaml_default
                      ? t('persist_yaml_default_on')
                      : t('persist_yaml_default_off')}
                  </span>
                ) : null}
              </div>
            </div>

            <div className={s0.persistMasterBox}>
              <div className={s0.persistMasterText}>
                <div className={s0.persistMasterTitle}>{t('persist_toggle_label')}</div>
                <div className={s0.persistMasterDesc}>{t('persist_toggle_desc')}</div>
              </div>
              <div className={s0.persistMasterControls}>
                <Switch
                  name="persist-runtime-config"
                  checked={persistEnabled}
                  disabled={isMutatingOverrides}
                  onChange={(val) => void handleTogglePersistConfig(val)}
                />
              </div>
            </div>

            <div className={s0.persistToolbar}>
              <span className={s0.persistCountLabel}>
                {t('persist_overrides_count', { count: overrideItems.length })}
              </span>
              <div className={s0.persistToolbarActions}>
                <button
                  type="button"
                  className={s0.miniBtn}
                  disabled={isMutatingOverrides}
                  onClick={() => void refreshOverrides()}
                  title={t('refresh')}
                >
                  <MdRefresh size={14} aria-hidden />
                  <span>{t('refresh')}</span>
                </button>
                {overrideItems.length > 0 ? (
                  <button
                    type="button"
                    className={cx(s0.miniBtn, s0.miniBtnDanger)}
                    disabled={isMutatingOverrides}
                    onClick={() => setConfirmClearOpen(true)}
                  >
                    <Trash2 size={13} />
                    <span>{t('persist_clear_all')}</span>
                  </button>
                ) : null}
              </div>
            </div>

            {!persistEnabled && overrideItems.length > 0 ? (
              <div className={s0.persistInactiveNotice}>{t('persist_overrides_inactive_hint')}</div>
            ) : null}

            {overrideItems.length === 0 ? (
              <div className={s0.persistEmpty}>{t('persist_overrides_empty')}</div>
            ) : (
              <div className={s0.overridesList}>
                {overrideItems.map((item) => {
                  const tsText = formatOverrideTimestamp(item.updated_at);
                  return (
                    <div key={item.key} className={s0.overrideRow}>
                      <div className={s0.overrideMeta}>
                        <span className={cx(s0.catBadge, s0[`cat_${item.category}`])}>
                          {formatOverrideCategory(item.category)}
                        </span>
                        <span className={s0.overrideTitle}>{formatOverrideKeyLabel(item.key)}</span>
                        <code className={s0.overrideKeyCode}>{item.key}</code>
                      </div>

                      <div className={s0.overrideDiff}>
                        {item.base_value !== undefined ? (
                          <>
                            <span
                              className={s0.overrideBaseVal}
                              title={`${t('persist_base_label')}: ${formatOverrideValue(item.base_value)}`}
                            >
                              {formatOverrideValue(item.base_value)}
                            </span>
                            <span className={s0.overrideArrow} aria-hidden>
                              →
                            </span>
                          </>
                        ) : null}
                        <span className={s0.overrideNewVal} title={formatOverrideValue(item.value)}>
                          {formatOverrideValue(item.value)}
                        </span>
                      </div>

                      <div className={s0.overrideRight}>
                        {tsText ? <span className={s0.overrideTime}>{tsText}</span> : null}
                        <button
                          type="button"
                          className={s0.miniBtn}
                          disabled={isMutatingOverrides}
                          onClick={() => void handleResetOverride(item.key)}
                        >
                          {t('persist_reset_one')}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        ) : null}

        {/* Management & Upgrades */}
        {showManagement ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <Tool size={20} />
              {t('management')}
            </div>
            <div className={s0.section}>
              <div>
                <div className={s0.label}>
                  <MdOutlineMemory size={16} aria-hidden />
                  calibox-core
                </div>
                {version.version ? (
                  <div className={s0.versionLine}>
                    <span className={s0.mono}>{version.version}</span>
                  </div>
                ) : null}
                <Button
                  start={<DownloadCloud size={16} />}
                  label={t('upgrade_core')}
                  isLoading={isUpgradingCore}
                  disabled={isUpgradingCore}
                  onClick={handleUpgradeCore}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdDashboard size={16} aria-hidden />
                  Calibox Dashboard
                </div>
                <div className={s0.versionLine}>
                  <span className={s0.mono}>v{__VERSION__}</span>
                </div>
                <Button
                  start={<DownloadCloud size={16} />}
                  label={t('upgrade_ui')}
                  isLoading={isUpgradingUI}
                  disabled={isUpgradingUI}
                  onClick={handleUpgradeUI}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdRefresh size={16} aria-hidden />
                  {t('mgmt_reload_section')}
                </div>
                <Button
                  start={<RotateCw size={16} />}
                  label={t('reload_config_file')}
                  isLoading={runningAction === 'reload'}
                  disabled={runningAction !== null}
                  onClick={() => handleManagementAction('reload')}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdOutlinePublic size={16} aria-hidden />
                  {t('mgmt_geo_section')}
                </div>
                <Button
                  start={<DownloadCloud size={16} />}
                  label={t('upgrade_geo')}
                  isLoading={runningAction === 'upgradeGeo'}
                  disabled={runningAction !== null}
                  onClick={() => handleManagementAction('upgradeGeo')}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdOutlineDns size={16} aria-hidden />
                  {t('mgmt_fakeip_section')}
                </div>
                <Button
                  start={<Trash2 size={16} />}
                  label={t('flush_fake_ip_pool')}
                  isLoading={runningAction === 'flushFakeIP'}
                  disabled={runningAction !== null}
                  onClick={() => handleManagementAction('flushFakeIP')}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdOutlineDns size={16} aria-hidden />
                  {t('mgmt_dns_section')}
                </div>
                <Button
                  start={<RefreshCw size={16} />}
                  label={t('flush_dns_cache')}
                  isLoading={runningAction === 'flushDNS'}
                  disabled={runningAction !== null}
                  onClick={() => handleManagementAction('flushDNS')}
                />
              </div>

              <div>
                <div className={s0.label}>
                  <MdRestartAlt size={16} aria-hidden />
                  {t('mgmt_restart_section')}
                </div>
                <Button
                  start={<RotateCw size={16} />}
                  label={t('restart_core')}
                  isLoading={runningAction === 'restart'}
                  disabled={runningAction !== null}
                  onClick={() => handleManagementAction('restart')}
                />
              </div>
            </div>
          </div>
        ) : null}

        {/* Appearance & Language */}
        {showAppearance ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <MdOutlinePalette size={20} />
              {t('appearance')}
            </div>
            <div className={s0.sectionWrap}>
              <div>
                <div className={s0.label}>{t('theme')}</div>
                <SegmentedControl
                  className={s0.segmentFit}
                  options={THEMES.map((name) => {
                    const Icon = THEME_ICONS[name];
                    return {
                      value: name,
                      label: (
                        <span className={s0.segLabel}>
                          <Icon size={16} aria-hidden />
                          {t(`theme_${name}`)}
                        </span>
                      ),
                    };
                  })}
                  value={theme}
                  onChange={(value) => dispatch(switchTheme(value))}
                  label={t('theme')}
                />
              </div>
              <div>
                <div className={s0.label}>
                  <MdOutlineLanguage size={16} aria-hidden />
                  {t('lang')}
                </div>
                <SegmentedControl
                  className={s0.segmentFit}
                  options={LANGS.map((code) => ({
                    value: code,
                    label: t(`lang_${code}`),
                  }))}
                  value={lang}
                  onChange={(value) => dispatch(switchLang(value))}
                  label={t('lang')}
                />
              </div>
              <div>
                <div className={s0.label}>{t('accent_color')}</div>
                <AccentSwatches accent={accent} onChange={(name) => dispatch(switchAccent(name))} />
              </div>
            </div>
          </div>
        ) : null}

        {/* Backend */}
        {showBackend ? (
          <div className={s0.card}>
            <div className={s0.sectionTitle}>
              <Monitor size={20} />
              {t('dashboard')}
            </div>
            <div className={s0.backendRow}>
              <button
                type="button"
                className={cx(s0.infoItem, s0.infoItemCopyable, s0.backendInfoBox)}
                onClick={() => copyText(apiConfig?.baseURL ?? '')}
                title={`${apiConfig?.baseURL ?? ''} — ${t('click_to_copy')}`}
              >
                <span className={s0.infoLabelRow}>
                  <span className={s0.infoLabel}>{t('current_backend')}</span>
                  <MdContentCopy size={12} className={s0.copyHintIcon} aria-hidden />
                </span>
                <span className={s0.infoValue}>
                  {getBackendContent(version) + (apiConfig?.baseURL ?? '')}
                </span>
              </button>
              <Button
                start={<LogOut size={16} />}
                label={t('switch_backend')}
                onClick={openAPIConfigModal}
              />
            </div>
          </div>
        ) : null}
      </div>

      <ConfirmModal
        isOpen={confirmClearOpen}
        message={t('persist_clear_confirm')}
        confirmText={t('persist_clear_all')}
        cancelText={t('cancel')}
        onClose={() => setConfirmClearOpen(false)}
        onConfirm={() => {
          setConfirmClearOpen(false);
          void handleClearOverrides();
        }}
      />
    </div>
  );
}
