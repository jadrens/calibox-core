import * as React from 'react';

import type { StatsBucket, StatsScope } from '~/api/stats';
import { toBuckets, type HistoryPoint, type HistoryStep } from '~/api/statsHistory';
import Button from '~/components/shared/Button';
import ConfirmModal from '~/components/shared/ConfirmModal';
import {
  Activity,
  Calendar,
  ChevronLeft,
  ChevronRight,
  Grid,
  List,
  Trash2,
  X,
} from '~/components/shared/FeatherIcons';
import { SegmentedControl } from '~/components/shared/SegmentedControl';
import Select from '~/components/shared/Select';
import { getResolvedLanguage, t } from '~/misc/i18n';
import {
  addDays,
  addMonths,
  coreTime,
  dateOf,
  daysBetween,
  fillPoints,
  lastDayOf,
  offsetMs,
  STEP_MS,
  totalOf,
} from '~/modules/stats/history';
import { useHistoryActions, useHistoryQuery } from '~/modules/stats/hooks';
import { formatBytes } from '~/modules/stats/utils';
import type { StatDimension } from '~/store/stats';
import { ClashAPIConfig } from '~/types';

import { CalendarView, DayBars, formatDay, formatSlot, HoursView, LineView } from './HistoryCharts';
import s from './TrafficHistory.module.scss';

type View = 'calendar' | 'hours' | 'line' | 'table';
type Preset = '1' | '7' | '30' | '90' | '365' | 'custom';

/** 选中的一天或一个时段，页面下方的排行随之变化 */
type Selection = { from: string; to: string; label: string; start: string; date: string };

export type HistoryRanking = { label: string; rows: StatsBucket[]; clear: () => void };

type Props = {
  apiConfig: ClashAPIConfig;
  scope: StatsScope;
  dimension: StatDimension;
  entry: { dimension: StatDimension; key: string } | null;
  startedAt?: string;
  autoRefresh: boolean;
  onClearEntry: () => void;
  onRanking: (ranking: HistoryRanking | null) => void;
};

const PRESETS: Exclude<Preset, 'custom'>[] = ['1', '7', '30', '90', '365'];
const TABLE_STEP = 50;

function autoStep(days: number): HistoryStep {
  if (days <= 2) return '5m';
  return days <= 31 ? '1h' : '1d';
}

export function TrafficHistory({
  apiConfig,
  scope,
  dimension,
  entry,
  startedAt,
  autoRefresh,
  onClearEntry,
  onRanking,
}: Props) {
  const today = dateOf(coreTime(Date.now(), offsetMs(startedAt ?? '')));
  const [view, setView] = React.useState<View>('calendar');
  const [month, setMonth] = React.useState(today.slice(0, 7));
  const [preset, setPreset] = React.useState<Preset>('7');
  const [custom, setCustom] = React.useState({ from: addDays(today, -6), to: today });
  const [stepChoice, setStepChoice] = React.useState<HistoryStep | 'auto'>('auto');
  const [selection, setSelection] = React.useState<Selection | null>(null);
  const [limit, setLimit] = React.useState(TABLE_STEP);
  const [confirmDelete, setConfirmDelete] = React.useState(false);
  const { enable, clear } = useHistoryActions(apiConfig);

  const range =
    view === 'calendar'
      ? { from: `${month}-01`, to: lastDayOf(month) }
      : preset === 'custom'
        ? custom
        : { from: addDays(today, 1 - Number(preset)), to: today };
  const days = daysBetween(range.from, range.to) + 1;
  const step: HistoryStep =
    view === 'calendar'
      ? '1d'
      : view === 'hours'
        ? '1h'
        : stepChoice === 'auto'
          ? autoStep(days)
          : stepChoice;
  // 按 5 分钟画一整年会有十万个点
  const tooFine = days * (STEP_MS['1d'] / STEP_MS[step]) > 10_000;
  const valid = days > 0 && days <= 3660 && !tooFine && (view !== 'hours' || days <= 366);
  const only = entry ? { by: entry.dimension, key: entry.key } : {};

  const main = useHistoryQuery(
    apiConfig,
    valid ? { step, ...range, scope, ...only } : null,
    autoRefresh,
  );
  const dayDate = view === 'calendar' ? selection?.date : undefined;
  const dayQuery = useHistoryQuery(
    apiConfig,
    dayDate ? { step: '1h', from: dayDate, to: dayDate, scope, ...only } : null,
    autoRefresh,
  );
  const ranking = useHistoryQuery(
    apiConfig,
    selection
      ? {
          step: view === 'calendar' ? '1d' : step,
          from: selection.from,
          to: selection.to,
          scope,
          by: dimension,
          limit: 1000,
        }
      : null,
    autoRefresh,
  );

  const data = main.data;
  const keys = ranking.data?.keys;
  React.useEffect(() => {
    onRanking(
      selection
        ? { label: selection.label, rows: toBuckets(keys), clear: () => setSelection(null) }
        : null,
    );
  }, [keys, onRanking, selection]);
  React.useEffect(() => {
    setSelection(null);
    setLimit(TABLE_STEP);
  }, [view, month, preset, custom, stepChoice, scope]);

  if (data === null) return null;

  const pickPoint = (p: HistoryPoint) => {
    if (selection?.start === p.start) return setSelection(null);
    const date = dateOf(p.start);
    if (step === '1d') {
      return setSelection({
        from: date,
        to: date,
        label: formatDay(date, true),
        start: p.start,
        date,
      });
    }
    // 补零的点不带时区，按结果的时区换算
    const iso = p.start.length > 16 ? p.start : `${p.start}:00${data?.from.slice(19) ?? 'Z'}`;
    const from = Date.parse(iso) / 1000;
    setSelection({
      from: String(from),
      to: String(from + STEP_MS[step] / 1000),
      label: formatSlot(p.start, step),
      start: p.start,
      date,
    });
  };

  const points = data?.points ?? [];
  const off = data && !data.enabled;
  const showOff = off && !data.first;
  const monthLabel = new Intl.DateTimeFormat(getResolvedLanguage() === 'zh' ? 'zh-CN' : 'en', {
    year: 'numeric',
    month: 'long',
    timeZone: 'UTC',
  }).format(new Date(`${month}-01T00:00:00Z`));
  const maxRow = Math.max(1, ...points.map(totalOf));

  let body: React.ReactNode = null;
  if (!data) {
    body = <p className={s.note}>{main.isError ? String(main.error) : '…'}</p>;
  } else if (view === 'calendar') {
    body = (
      <>
        <CalendarView
          month={month}
          points={points}
          today={today}
          selected={selection?.date}
          onSelect={(date) =>
            pickPoint({ start: `${date}T00:00:00`, upload: 0, download: 0, connections: 0 })
          }
        />
        {dayDate ? (
          <div className={s.dayDetail}>
            <h3>{formatDay(dayDate, true)}</h3>
            {dayQuery.data?.points.length ? (
              <DayBars date={dayDate} points={dayQuery.data.points} />
            ) : (
              <p className={s.note}>
                {points.some((p) => dateOf(p.start) === dayDate) && dayQuery.isSuccess
                  ? t('history_ranking_of_day')
                  : t('history_empty')}
              </p>
            )}
          </div>
        ) : null}
      </>
    );
  } else if (points.length === 0) {
    body = <p className={s.note}>{t('history_empty')}</p>;
  } else if (view === 'hours') {
    body = (
      <HoursView {...range} points={points} selected={selection?.start} onSelect={pickPoint} />
    );
  } else if (view === 'line') {
    body = <LineView points={fillPoints(data, Date.now())} step={data.step} onSelect={pickPoint} />;
  } else {
    const rows = [...points].reverse();
    body = (
      <div className={s.tableWrap}>
        <table className={s.table}>
          <thead>
            <tr>
              <th>{t('history_time')}</th>
              <th aria-hidden />
              <th>{t('stats_col_total')}</th>
              <th>{t('Download')}</th>
              <th>{t('Upload')}</th>
              <th>{t('Connections')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((p) => (
              <tr key={p.start} data-selected={selection?.start === p.start}>
                <td>
                  <button type="button" onClick={() => pickPoint(p)}>
                    {formatSlot(p.start, data.step)}
                  </button>
                </td>
                <td className={s.rowBar} aria-hidden>
                  <i style={{ width: `${(totalOf(p) / maxRow) * 100}%` }} />
                </td>
                <td>{formatBytes(totalOf(p))}</td>
                <td>{formatBytes(p.download)}</td>
                <td>{formatBytes(p.upload)}</td>
                <td>{p.connections}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length > limit ? (
          <Button onClick={() => setLimit((n) => n + TABLE_STEP * 4)}>
            {t('stats_show_more', { count: String(Math.min(TABLE_STEP * 4, rows.length - limit)) })}
          </Button>
        ) : null}
      </div>
    );
  }

  return (
    <section className={s.card} aria-label={t('history_title')}>
      <div className={s.header}>
        <h2>{t('history_title')}</h2>
        {data ? (
          <span className={s.sum}>
            {formatBytes(totalOf(data))} · ↓ {formatBytes(data.download)} · ↑{' '}
            {formatBytes(data.upload)}
          </span>
        ) : null}
        {entry ? (
          <button
            type="button"
            className={s.entry}
            title={t('history_all_traffic')}
            onClick={onClearEntry}
          >
            <span>{entry.key}</span>
            <X size={14} />
          </button>
        ) : null}
        {data?.first ? (
          <button
            type="button"
            className={s.iconButton}
            title={t('history_delete')}
            aria-label={t('history_delete')}
            disabled={clear.isPending}
            onClick={() => setConfirmDelete(true)}
          >
            <Trash2 size={16} />
          </button>
        ) : null}
      </div>

      {showOff ? (
        <div className={s.off}>
          <h3>{t('history_off_title')}</h3>
          <p>{t('history_off_hint')}</p>
          <div>
            <Button disabled={enable.isPending} onClick={() => enable.mutate(true)}>
              {t('history_enable_saved')}
            </Button>
            {data.persist ? null : (
              <Button
                kind="minimal"
                disabled={enable.isPending}
                onClick={() => enable.mutate(false)}
              >
                {t('history_enable_memory')}
              </Button>
            )}
          </div>
        </div>
      ) : (
        <>
          <div className={s.controls}>
            <SegmentedControl<View>
              label={t('history_title')}
              value={view}
              onChange={setView}
              className={s.views}
              options={[
                {
                  value: 'calendar',
                  title: t('history_calendar'),
                  label: <ViewLabel icon={<Calendar size={15} />} text={t('history_calendar')} />,
                },
                {
                  value: 'hours',
                  title: t('history_hours'),
                  label: <ViewLabel icon={<Grid size={15} />} text={t('history_hours')} />,
                },
                {
                  value: 'line',
                  title: t('history_line'),
                  label: <ViewLabel icon={<Activity size={15} />} text={t('history_line')} />,
                },
                {
                  value: 'table',
                  title: t('history_table'),
                  label: <ViewLabel icon={<List size={15} />} text={t('history_table')} />,
                },
              ]}
            />
            {view === 'calendar' ? (
              <div className={s.month}>
                <button
                  type="button"
                  className={s.iconButton}
                  aria-label={t('history_prev_month')}
                  onClick={() => setMonth((m) => addMonths(m, -1))}
                >
                  <ChevronLeft size={20} />
                </button>
                <span>{monthLabel}</span>
                <button
                  type="button"
                  className={s.iconButton}
                  aria-label={t('history_next_month')}
                  disabled={month >= today.slice(0, 7)}
                  onClick={() => setMonth((m) => addMonths(m, 1))}
                >
                  <ChevronRight size={20} />
                </button>
              </div>
            ) : (
              <div className={s.range}>
                <Select
                  aria-label={t('history_range')}
                  selected={preset}
                  onChange={(e) => setPreset(e.target.value as Preset)}
                  options={[
                    ...PRESETS.filter((p) => view !== 'hours' || p !== '1').map((p) => [
                      p,
                      t(`history_${p}d`),
                    ]),
                    ['custom', t('history_custom')],
                  ]}
                />
                {preset === 'custom' ? (
                  <>
                    <input
                      type="date"
                      aria-label={t('history_from')}
                      value={custom.from}
                      max={custom.to}
                      onChange={(e) =>
                        e.target.value && setCustom((c) => ({ ...c, from: e.target.value }))
                      }
                    />
                    <span>–</span>
                    <input
                      type="date"
                      aria-label={t('history_to')}
                      value={custom.to}
                      min={custom.from}
                      max={today}
                      onChange={(e) =>
                        e.target.value && setCustom((c) => ({ ...c, to: e.target.value }))
                      }
                    />
                  </>
                ) : null}
                {view === 'hours' ? null : (
                  <Select
                    aria-label={t('history_step')}
                    selected={stepChoice}
                    onChange={(e) => setStepChoice(e.target.value as HistoryStep | 'auto')}
                    options={[
                      [
                        'auto',
                        `${t('history_step_auto')} (${t(`history_step_${autoStep(days)}`)})`,
                      ],
                      ['5m', t('history_step_5m')],
                      ['1h', t('history_step_1h')],
                      ['1d', t('history_step_1d')],
                    ]}
                  />
                )}
              </div>
            )}
          </div>
          {off ? <p className={s.note}>{t('history_paused')}</p> : null}
          {data?.enabled && !data.persist ? (
            <p className={s.note}>{t('history_memory_only')}</p>
          ) : null}
          {valid ? body : <p className={s.note}>{t('history_too_fine')}</p>}
        </>
      )}

      <ConfirmModal
        isOpen={confirmDelete}
        message={t('history_delete_confirm')}
        confirmText={t('history_delete')}
        cancelText={t('cancel')}
        onClose={() => setConfirmDelete(false)}
        onConfirm={() => {
          setConfirmDelete(false);
          setSelection(null);
          clear.mutate();
        }}
      />
    </section>
  );
}

function ViewLabel({ icon, text }: { icon: React.ReactNode; text: string }) {
  return (
    <span className={s.viewLabel}>
      {icon}
      <span>{text}</span>
    </span>
  );
}
