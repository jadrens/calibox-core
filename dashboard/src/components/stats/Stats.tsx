import cx from 'clsx';
import { useAtom, useAtomValue } from 'jotai';
import * as React from 'react';
import { Link } from 'react-router-dom';

import Button from '~/components/shared/Button';
import ConfirmModal from '~/components/shared/ConfirmModal';
import {
  ArrowDown,
  ChevronDown,
  ChevronUp,
  Cpu,
  History,
  Link as LinkIcon,
  Pause,
  Play,
  RefreshCw,
  SwapVert,
  Trash2,
  X,
} from '~/components/shared/FeatherIcons';
import {
  HeaderActions,
  HeaderButton,
  HeaderRowBreak,
  HeaderSearch,
  HeaderTab,
  HeaderTabs,
  HeaderTitle,
  PageHeader,
} from '~/components/shared/PageHeader';
import { SegmentedControl } from '~/components/shared/SegmentedControl';
import { TextFilter } from '~/components/shared/TextFilter';
import { t } from '~/misc/i18n';
import {
  useFilteredStatRows,
  useMemoryStream,
  useResetStats,
  useStatsQuery,
  useTrafficHistory,
} from '~/modules/stats/hooks';
import {
  formatBytes,
  formatPercent,
  getDefaultStatSortDir,
  isDimensionCollectorEnabled,
  splitBytes,
  STAT_DIMENSIONS,
} from '~/modules/stats/utils';
import {
  StatDimension,
  statDimensionAtom,
  statFilterTextAtom,
  statScopeAtom,
  statSortAtom,
  StatSortKey,
} from '~/store/stats';
import { toast } from '~/store/toast';
import { ClashAPIConfig } from '~/types';

import s from './Stats.module.scss';
import { TrafficChart } from './TrafficChart';
import { TrafficHistory, type HistoryRanking } from './TrafficHistory';

type Props = {
  apiConfig: ClashAPIConfig;
};

const INITIAL_VISIBLE_ROWS = 100;
const VISIBLE_STEP = 100;

const DIM_LABEL_KEYS: Record<StatDimension, string> = {
  outbounds: 'stats_tab_outbounds',
  apps: 'stats_tab_apps',
  domains: 'stats_tab_domains',
  inbounds: 'stats_tab_inbounds',
  users: 'stats_tab_users',
};

function copyKey(key: string) {
  if (!key || typeof navigator === 'undefined' || !navigator.clipboard) return;
  void navigator.clipboard
    .writeText(key)
    .then(() => {
      toast('success', t('copied_to_clipboard', { value: key.slice(0, 64) }));
    })
    .catch(() => {
      /* clipboard permission denied */
    });
}

function SortHeader({
  label,
  sortKey,
  activeKey,
  dir,
  alignRight,
  onToggle,
}: {
  label: string;
  sortKey: StatSortKey;
  activeKey: StatSortKey;
  dir: 'asc' | 'desc';
  alignRight?: boolean;
  onToggle: (key: StatSortKey) => void;
}) {
  const isActive = activeKey === sortKey;
  return (
    <button
      type="button"
      className={cx(s.sortBtn, alignRight && s.sortBtnRight, isActive && s.sortBtnActive)}
      onClick={() => onToggle(sortKey)}
    >
      <span>{label}</span>
      {isActive ? dir === 'asc' ? <ChevronUp size={13} /> : <ChevronDown size={13} /> : null}
    </button>
  );
}

export default function Stats({ apiConfig }: Props) {
  const [autoRefresh, setAutoRefresh] = React.useState(true);
  const [confirmResetOpen, setConfirmResetOpen] = React.useState(false);
  const [visibleLimit, setVisibleLimit] = React.useState(INITIAL_VISIBLE_ROWS);

  const [activeDim, setActiveDim] = useAtom(statDimensionAtom);
  const [sort, setSort] = useAtom(statSortAtom);
  const filterText = useAtomValue(statFilterTextAtom);

  const [scopeChoice, setScope] = useAtom(statScopeAtom);
  const [persist, setPersist] = React.useState(true);
  const scope = scopeChoice ?? (persist ? 'all' : 'runtime');
  const [entry, setEntry] = React.useState<{ dimension: StatDimension; key: string } | null>(null);
  const [ranking, setRanking] = React.useState<HistoryRanking | null>(null);

  const statsQuery = useStatsQuery(apiConfig, scope, autoRefresh);
  const supported = statsQuery.data ? statsQuery.data.supported : true;
  const stats = statsQuery.data?.supported ? statsQuery.data.data : null;

  const corePersist = stats?.config.persist;
  React.useEffect(() => {
    if (corePersist !== undefined) setPersist(corePersist);
  }, [corePersist]);

  const traffic = useTrafficHistory(apiConfig, autoRefresh && supported, 60);
  const memory = useMemoryStream(apiConfig, autoRefresh && supported);

  const resetMutation = useResetStats(apiConfig, () => {
    traffic.clear();
  });

  React.useEffect(() => {
    setVisibleLimit(INITIAL_VISIBLE_ROWS);
  }, [activeDim, filterText]);

  const activeBuckets = React.useMemo(() => {
    if (ranking) return ranking.rows;
    if (!stats) return [];
    return stats[activeDim] ?? [];
  }, [ranking, stats, activeDim]);

  const { rows, filteredUpload, filteredDownload, maxRowTraffic } =
    useFilteredStatRows(activeBuckets);

  const visibleRows = React.useMemo(() => rows.slice(0, visibleLimit), [rows, visibleLimit]);

  const handleToggleSort = React.useCallback(
    (key: StatSortKey) => {
      setSort((prev) =>
        prev.key === key
          ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
          : { key, dir: getDefaultStatSortDir(key) },
      );
    },
    [setSort],
  );

  const handleConfirmReset = React.useCallback(() => {
    setConfirmResetOpen(false);
    resetMutation.mutate();
  }, [resetMutation]);

  const uploadTotal = stats?.uploadTotal ?? 0;
  const downloadTotal = stats?.downloadTotal ?? 0;
  const liveDown = autoRefresh
    ? (traffic.latest?.down ?? stats?.down ?? 0)
    : (stats?.down ?? traffic.latest?.down ?? 0);
  const liveUp = autoRefresh
    ? (traffic.latest?.up ?? stats?.up ?? 0)
    : (stats?.up ?? traffic.latest?.up ?? 0);

  const [totalVal, totalUnit] = splitBytes(uploadTotal + downloadTotal);
  const [dlRateVal, dlRateUnit] = splitBytes(liveDown);
  const [memVal, memUnit] = splitBytes(memory.inuse);

  const collectorEnabled = isDimensionCollectorEnabled(activeDim, stats?.config);
  const hasFilter = filterText.trim().length > 0;
  const errorMessage =
    statsQuery.error instanceof Error ? statsQuery.error.message : String(statsQuery.error ?? '');

  return (
    <div className={s.page}>
      <PageHeader>
        <HeaderTitle>{t('Stats')}</HeaderTitle>

        <HeaderTabs label={t('Stats')}>
          {STAT_DIMENSIONS.map((dim) => (
            <HeaderTab
              key={dim}
              active={activeDim === dim}
              label={t(DIM_LABEL_KEYS[dim])}
              count={stats ? stats[dim].length : undefined}
              onClick={() => setActiveDim(dim)}
            />
          ))}
        </HeaderTabs>

        <HeaderRowBreak />

        <HeaderSearch className={s.search}>
          <TextFilter textAtom={statFilterTextAtom} placeholder={t('search_stats_placeholder')} />
        </HeaderSearch>

        <HeaderActions>
          <HeaderButton
            variant={autoRefresh ? 'ghost' : 'paused'}
            icon={autoRefresh ? <Pause size={16} /> : <Play size={16} />}
            label={autoRefresh ? t('Pause Refresh') : t('Resume Refresh')}
            onClick={() => setAutoRefresh((v) => !v)}
          />
          <HeaderButton
            icon={<RefreshCw size={16} />}
            label={t('refresh')}
            busy={statsQuery.isFetching}
            disabled={statsQuery.isFetching}
            onClick={() => {
              void statsQuery.refetch();
            }}
          />
          <HeaderButton
            variant="danger"
            icon={<Trash2 size={16} />}
            label={t('stats_reset')}
            disabled={!supported || resetMutation.isPending}
            onClick={() => setConfirmResetOpen(true)}
          />
        </HeaderActions>
      </PageHeader>

      <div className={s.content}>
        {!supported ? (
          <div className={s.stateCard}>
            <h3>{t('stats_unsupported_title')}</h3>
            <p>{t('stats_unsupported_hint')}</p>
          </div>
        ) : statsQuery.isError && !stats ? (
          <div className={s.stateCard}>
            <h3>{t('stats_load_error')}</h3>
            <p>{errorMessage}</p>
            <Button onClick={() => void statsQuery.refetch()}>{t('refresh')}</Button>
          </div>
        ) : (
          <>
            <div className={s.scopeRow}>
              <SegmentedControl
                label={t('scope_label')}
                value={scope}
                onChange={setScope}
                className={s.scope}
                options={[
                  { value: 'all', label: t('scope_all'), title: t('scope_all_hint') },
                  { value: 'runtime', label: t('scope_runtime'), title: t('scope_runtime_hint') },
                ]}
              />
              {stats?.startedAt ? (
                <span className={s.started}>
                  {t('scope_started', { time: stats.startedAt.slice(0, 16).replace('T', ' ') })}
                </span>
              ) : null}
            </div>

            <div className={s.kpiGrid}>
              <div className={s.kpiCard}>
                <span className={s.kpiLabel}>
                  <span className={s.kpiIcon} aria-hidden>
                    <SwapVert size={14} />
                  </span>
                  <span>{t('total_traffic')}</span>
                </span>
                <div className={s.kpiValueRow}>
                  <span className={s.kpiValue}>{totalVal}</span>
                  <span className={s.kpiUnit}>{totalUnit}</span>
                </div>
                <span className={s.kpiHint}>
                  ↓ {formatBytes(downloadTotal)} · ↑ {formatBytes(uploadTotal)}
                </span>
              </div>

              <div className={s.kpiCard}>
                <span className={s.kpiLabel}>
                  <span className={s.kpiIcon} aria-hidden>
                    <ArrowDown size={14} />
                  </span>
                  <span>{t('realtime_traffic')}</span>
                </span>
                <div className={s.kpiValueRow}>
                  <span className={cx(s.kpiValue, s.downloadTone)}>{dlRateVal}</span>
                  <span className={s.kpiUnit}>{dlRateUnit}/s</span>
                </div>
                <span className={s.kpiHint}>↑ {formatBytes(liveUp)}/s</span>
              </div>

              <div className={s.kpiCard}>
                <span className={s.kpiLabel}>
                  <span className={s.kpiIcon} aria-hidden>
                    <LinkIcon size={14} />
                  </span>
                  <span>{t('Active Connections')}</span>
                </span>
                <div className={s.kpiValueRow}>
                  <span className={s.kpiValue}>{stats?.activeConnections ?? 0}</span>
                  <span className={s.kpiUnit}>{t('conn_unit')}</span>
                </div>
                <span className={s.kpiHint}>
                  {t('stats_conn_summary', {
                    total: String(stats?.totalConnections ?? 0),
                    closed: String(stats?.closedConnections ?? 0),
                  })}
                </span>
              </div>

              <div className={s.kpiCard}>
                <span className={s.kpiLabel}>
                  <span className={s.kpiIcon} aria-hidden>
                    <Cpu size={14} />
                  </span>
                  <span>{t('Memory Usage')}</span>
                </span>
                <div className={s.kpiValueRow}>
                  <span className={s.kpiValue}>{memory.hasData ? memVal : '—'}</span>
                  <span className={s.kpiUnit}>{memory.hasData ? memUnit : ''}</span>
                </div>
                <span className={s.kpiHint}>
                  {memory.hasData
                    ? `${t('memory_peak')}: ${formatBytes(memory.peak)}`
                    : stats?.config.persist
                      ? `${t('stats_persist')}: ${t('on')}`
                      : `${t('stats_persist')}: ${t('off')}`}
                </span>
              </div>
            </div>

            <TrafficChart
              samples={traffic.samples}
              latestDown={liveDown}
              latestUp={liveUp}
              peakDown={traffic.peakDown}
              peakUp={traffic.peakUp}
              maxPoints={60}
            />

            {stats ? (
              <TrafficHistory
                apiConfig={apiConfig}
                scope={scope}
                dimension={activeDim}
                entry={entry}
                startedAt={stats.startedAt}
                autoRefresh={autoRefresh}
                onClearEntry={() => setEntry(null)}
                onRanking={setRanking}
              />
            ) : null}

            {stats ? (
              <div className={s.collectorBar}>
                <div className={s.collectorChips}>
                  <span className={s.collectorTitle}>{t('stats_collectors')}</span>
                  <span className={cx(s.chip, stats.config.connections && s.chipOn)}>
                    <span className={s.chipDot} aria-hidden />
                    {t('stats_connections')}: {stats.config.connections ? t('on') : t('off')}
                  </span>
                  <span className={cx(s.chip, stats.config.apps && s.chipOn)}>
                    <span className={s.chipDot} aria-hidden />
                    {t('stats_apps')}: {stats.config.apps ? t('on') : t('off')}
                  </span>
                  <span className={cx(s.chip, stats.config.users && s.chipOn)}>
                    <span className={s.chipDot} aria-hidden />
                    {t('stats_users')}: {stats.config.users ? t('on') : t('off')}
                  </span>
                  <span className={cx(s.chip, stats.config.persist && s.chipOn)}>
                    <span className={s.chipDot} aria-hidden />
                    {t('stats_persist')}: {stats.config.persist ? t('on') : t('off')}
                  </span>
                  <span className={cx(s.chip, stats.config.history && s.chipOn)}>
                    <span className={s.chipDot} aria-hidden />
                    {t('stats_history')}: {stats.config.history ? t('on') : t('off')}
                  </span>
                </div>
                <Link to="/configs" className={s.configLink}>
                  {t('stats_manage_in_config')}
                </Link>
              </div>
            ) : null}

            <section className={s.tableCard}>
              {!collectorEnabled ? (
                <div className={s.disabledNotice}>
                  <span>{t('stats_collector_disabled')}</span>
                  <Link to="/configs" className={s.configLink}>
                    {t('stats_manage_in_config')}
                  </Link>
                </div>
              ) : null}

              {ranking ? (
                <button type="button" className={s.rankingChip} onClick={ranking.clear}>
                  {t('history_ranking_for', { time: ranking.label })}
                  <X size={14} aria-label={t('history_clear_selection')} />
                </button>
              ) : null}

              <div className={s.tableScroll}>
                <div className={s.tableHead}>
                  <span className={s.rankCol}>#</span>
                  <SortHeader
                    label={t('stats_col_name')}
                    sortKey="key"
                    activeKey={sort.key}
                    dir={sort.dir}
                    onToggle={handleToggleSort}
                  />
                  <span>{t('stats_col_share')}</span>
                  <SortHeader
                    label={t('stats_col_total')}
                    sortKey="total"
                    activeKey={sort.key}
                    dir={sort.dir}
                    alignRight
                    onToggle={handleToggleSort}
                  />
                  <SortHeader
                    label={t('Download')}
                    sortKey="download"
                    activeKey={sort.key}
                    dir={sort.dir}
                    alignRight
                    onToggle={handleToggleSort}
                  />
                  <SortHeader
                    label={t('Upload')}
                    sortKey="upload"
                    activeKey={sort.key}
                    dir={sort.dir}
                    alignRight
                    onToggle={handleToggleSort}
                  />
                  <SortHeader
                    label={t('Connections')}
                    sortKey="connections"
                    activeKey={sort.key}
                    dir={sort.dir}
                    alignRight
                    onToggle={handleToggleSort}
                  />
                </div>

                {visibleRows.length > 0 ? (
                  <div className={s.rowList}>
                    {visibleRows.map((row, idx) => {
                      const dlWidth =
                        maxRowTraffic > 0 ? Math.min(100, (row.download / maxRowTraffic) * 100) : 0;
                      const ulWidth =
                        maxRowTraffic > 0 ? Math.min(100, (row.upload / maxRowTraffic) * 100) : 0;
                      const showUid =
                        activeDim === 'apps' && row.uid !== null && row.uid !== undefined;
                      return (
                        <div key={row.key} className={s.row}>
                          <span className={s.rankCell}>{idx + 1}</span>

                          <div className={s.nameCell}>
                            <button
                              type="button"
                              className={s.keyButton}
                              title={`${row.key} · ${t('click_to_copy')}`}
                              onClick={() => copyKey(row.key)}
                            >
                              {row.key}
                            </button>
                            {stats?.config.history ? (
                              <button
                                type="button"
                                className={s.historyButton}
                                title={t('history_only')}
                                aria-label={`${t('history_only')}: ${row.key}`}
                                onClick={() => setEntry({ dimension: activeDim, key: row.key })}
                              >
                                <History size={15} />
                              </button>
                            ) : null}
                            {showUid ? <span className={s.uidBadge}>UID {row.uid}</span> : null}
                          </div>

                          <div className={s.barCell}>
                            <div className={s.barTrack} aria-hidden="true">
                              {dlWidth > 0 ? (
                                <div className={s.barDownload} style={{ width: `${dlWidth}%` }} />
                              ) : null}
                              {ulWidth > 0 ? (
                                <div className={s.barUpload} style={{ width: `${ulWidth}%` }} />
                              ) : null}
                            </div>
                            <span className={s.shareText}>{formatPercent(row.share)}</span>
                          </div>

                          <span className={cx(s.numCell, s.numTotal)}>
                            {formatBytes(row.total)}
                          </span>
                          <span className={cx(s.numCell, s.downloadTone)}>
                            {formatBytes(row.download)}
                          </span>
                          <span className={cx(s.numCell, s.uploadTone)}>
                            {formatBytes(row.upload)}
                          </span>
                          <span className={s.connsCell}>
                            <span>{row.connections}</span>
                            {row.active > 0 ? (
                              <span className={s.activePill}>{row.active}</span>
                            ) : null}
                          </span>

                          <div className={s.mobileMeta}>
                            <span className={s.downloadTone}>↓ {formatBytes(row.download)}</span>
                            <span className={s.uploadTone}>↑ {formatBytes(row.upload)}</span>
                            <span>
                              {row.connections} {t('conn_unit')}
                            </span>
                            {row.active > 0 ? (
                              <span className={s.activePill}>{row.active}</span>
                            ) : null}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : null}
              </div>

              {visibleRows.length === 0 ? (
                <div className={s.emptyTable}>
                  <h3>{hasFilter ? t('stats_no_match_title') : t('stats_empty_title')}</h3>
                  <p>{hasFilter ? t('stats_no_match_hint') : t('stats_empty_hint')}</p>
                </div>
              ) : null}

              <div className={s.tableFooter}>
                <span>
                  {t('stats_shown', {
                    shown: String(visibleRows.length),
                    total: String(rows.length),
                  })}
                </span>
                {rows.length > visibleLimit ? (
                  <div className={s.footerActions}>
                    <Button onClick={() => setVisibleLimit((v) => v + VISIBLE_STEP)}>
                      {t('stats_show_more', {
                        count: String(Math.min(VISIBLE_STEP, rows.length - visibleLimit)),
                      })}
                    </Button>
                    <Button onClick={() => setVisibleLimit(rows.length)}>
                      {t('stats_show_all')}
                    </Button>
                  </div>
                ) : null}
                <div className={s.footerSummary}>
                  <span className={s.downloadTone}>↓ {formatBytes(filteredDownload)}</span>
                  <span className={s.uploadTone}>↑ {formatBytes(filteredUpload)}</span>
                </div>
              </div>
            </section>
          </>
        )}
      </div>

      <ConfirmModal
        isOpen={confirmResetOpen}
        message={t('stats_reset_confirm')}
        confirmText={t('stats_reset_confirm_yes')}
        cancelText={t('cancel')}
        onClose={() => setConfirmResetOpen(false)}
        onConfirm={handleConfirmReset}
      />
    </div>
  );
}
