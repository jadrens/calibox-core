import cx from 'clsx';
import * as React from 'react';

import type { HistoryPoint, HistoryStep } from '~/api/statsHistory';
import { getResolvedLanguage, t } from '~/misc/i18n';
import {
  addDays,
  calendarDays,
  dateOf,
  heatLevel,
  hourOf,
  niceMax,
  totalOf,
} from '~/modules/stats/history';
import { formatBytes } from '~/modules/stats/utils';

import s from './TrafficHistory.module.scss';

const HOURS = Array.from({ length: 24 }, (_, i) => i);
const LEVELS = [1, 2, 3, 4, 5];
const two = (n: number) => String(n).padStart(2, '0');

const locale = () => (getResolvedLanguage() === 'zh' ? 'zh-CN' : 'en');

export function formatDay(date: string, weekday = false): string {
  return new Intl.DateTimeFormat(locale(), {
    month: 'short',
    day: 'numeric',
    weekday: weekday ? 'short' : undefined,
    timeZone: 'UTC',
  }).format(new Date(`${date}T00:00:00Z`));
}

export function formatSlot(start: string, step: HistoryStep): string {
  const day = formatDay(dateOf(start), step === '1d');
  return step === '1d' ? day : `${day} ${start.slice(11, 16)}`;
}

type Tip = { x: number; y: number; title: string; point?: HistoryPoint };

/** 提示框放在图表容器内，靠近右边缘时翻到左侧 */
function useTip() {
  const ref = React.useRef<HTMLDivElement>(null);
  const [tip, setTip] = React.useState<Tip | null>(null);
  const show = (target: Element, title: string, point?: HistoryPoint) => {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return;
    const r = target.getBoundingClientRect();
    setTip({ x: r.left - box.left + r.width / 2, y: r.top - box.top, title, point });
  };
  const width = ref.current?.clientWidth ?? 0;
  const node = tip ? (
    <div
      className={s.tip}
      style={{ left: Math.min(Math.max(tip.x, 80), Math.max(80, width - 80)), top: tip.y }}
      role="status"
    >
      <strong>{tip.title}</strong>
      <span>
        <i className={s.dotDown} /> {t('Download')} <b>{formatBytes(tip.point?.download ?? 0)}</b>
      </span>
      <span>
        <i className={s.dotUp} /> {t('Upload')} <b>{formatBytes(tip.point?.upload ?? 0)}</b>
      </span>
      <span>
        {t('Connections')} <b>{tip.point?.connections ?? 0}</b>
      </span>
    </div>
  ) : null;
  return { ref, setTip, show, hide: () => setTip(null), node };
}

function Legend({ tile }: { tile?: boolean }) {
  return (
    <div className={s.scale} aria-hidden>
      <span>{t('history_less')}</span>
      {[0, ...LEVELS].map((level) => (
        <i key={level} className={cx(tile ? s.tileLevel : s.level)} data-level={level} />
      ))}
      <span>{t('history_more')}</span>
    </div>
  );
}

export function CalendarView({
  month,
  points,
  today,
  selected,
  onSelect,
}: {
  month: string;
  points: HistoryPoint[];
  today: string;
  selected?: string;
  onSelect: (date: string) => void;
}) {
  const tip = useTip();
  const byDay = new Map(points.map((p) => [dateOf(p.start), p]));
  const max = Math.max(0, ...points.map(totalOf));
  const days = calendarDays(month);
  return (
    <div className={s.chart} ref={tip.ref} onMouseLeave={tip.hide}>
      <div className={s.calendar}>
        {days.slice(0, 7).map((day) => (
          <span key={day} className={s.weekday}>
            {new Intl.DateTimeFormat(locale(), { weekday: 'short', timeZone: 'UTC' }).format(
              new Date(`${day}T00:00:00Z`),
            )}
          </span>
        ))}
        {days.map((day) => {
          if (!day.startsWith(month)) return <span key={day} />;
          const point = byDay.get(day);
          const total = totalOf(point);
          const dayNum = Number(day.slice(8));
          const valText = total > 0 ? formatBytes(total) : '';
          const hover = (e: { currentTarget: Element }) =>
            tip.show(e.currentTarget, formatDay(day, true), point);
          return (
            <button
              key={day}
              type="button"
              className={cx(s.day, day === today && s.today, day === selected && s.selected)}
              data-level={heatLevel(total, max)}
              disabled={day > today}
              aria-pressed={day === selected}
              onClick={() => onSelect(day)}
              onMouseEnter={hover}
              onFocus={hover}
              onBlur={tip.hide}
            >
              <span className={s.dayNumber}>{dayNum}</span>{' '}
              <span className={s.dayValue}>{valText}</span>
              <span className="visually-hidden">
                {` (${formatDay(day, true)}: ${formatBytes(total)})`}
              </span>
            </button>
          );
        })}
      </div>
      <Legend tile />
      {tip.node}
    </div>
  );
}

export function HoursView({
  from,
  to,
  points,
  selected,
  onSelect,
}: {
  from: string;
  to: string;
  points: HistoryPoint[];
  selected?: string;
  onSelect: (point: HistoryPoint) => void;
}) {
  const tip = useTip();
  const cells = new Map<string, HistoryPoint>();
  for (const p of points) cells.set(p.start.slice(0, 13), p);
  const max = Math.max(0, ...points.map(totalOf));
  const days: string[] = [];
  for (let day = from; day <= to; day = addDays(day, 1)) days.push(day);
  const every = days.length > 31 ? 7 : days.length > 14 ? 2 : 1;
  return (
    <div className={s.chart} ref={tip.ref} onMouseLeave={tip.hide}>
      <div className={cx(s.hours, days.length > 31 && s.dense)}>
        <span />
        {HOURS.map((h) => (
          <span key={h} className={s.hourLabel}>
            {h % 3 === 0 ? two(h) : ''}
          </span>
        ))}
        {days.map((day, i) => (
          <React.Fragment key={day}>
            <span className={s.rowLabel}>
              {(days.length - 1 - i) % every === 0 ? formatDay(day) : ''}
            </span>
            {HOURS.map((h) => {
              const id = `${day}T${two(h)}`;
              const point = cells.get(id);
              const title = `${formatDay(day, true)} ${two(h)}:00`;
              if (!point) {
                return (
                  <span
                    key={h}
                    className={s.level}
                    data-level={0}
                    onMouseEnter={(e) => tip.show(e.currentTarget, title)}
                  />
                );
              }
              return (
                <button
                  key={h}
                  type="button"
                  className={cx(s.level, selected === point.start && s.selected)}
                  data-level={heatLevel(totalOf(point), max)}
                  aria-label={`${title}: ${formatBytes(totalOf(point))}`}
                  onClick={() => onSelect(point)}
                  onMouseEnter={(e) => tip.show(e.currentTarget, title, point)}
                  onFocus={(e) => tip.show(e.currentTarget, title, point)}
                  onBlur={tip.hide}
                />
              );
            })}
          </React.Fragment>
        ))}
      </div>
      <Legend />
      {tip.node}
    </div>
  );
}

/** 某一天 24 小时的柱状图，下载和上传叠放 */
export function DayBars({ date, points }: { date: string; points: HistoryPoint[] }) {
  const tip = useTip();
  const byHour = new Map(points.map((p) => [hourOf(p.start), p]));
  const max = niceMax(Math.max(0, ...points.map(totalOf)));
  return (
    <div className={s.chart} ref={tip.ref} onMouseLeave={tip.hide}>
      <div className={s.bars}>
        {HOURS.map((h) => {
          const point = byHour.get(h);
          const height = (n: number) => `${(n / max) * 100}%`;
          return (
            <div
              key={h}
              className={s.barSlot}
              onMouseEnter={(e) =>
                tip.show(e.currentTarget, `${formatDay(date)} ${two(h)}:00`, point)
              }
            >
              <div className={s.bar}>
                {point ? (
                  <>
                    <i className={s.barUp} style={{ height: height(point.upload) }} />
                    <i className={s.barDown} style={{ height: height(point.download) }} />
                  </>
                ) : null}
              </div>
              <span className={s.hourLabel}>{h % 3 === 0 ? two(h) : ''}</span>
            </div>
          );
        })}
        <span className={s.barMax}>{formatBytes(max)}</span>
      </div>
      {tip.node}
    </div>
  );
}

const HEIGHT = 240;
const PAD = { top: 12, right: 12, bottom: 26, left: 64 };

export function LineView({
  points,
  step,
  onSelect,
}: {
  points: HistoryPoint[];
  step: HistoryStep;
  onSelect: (point: HistoryPoint) => void;
}) {
  const tip = useTip();
  const [width, setWidth] = React.useState(800);
  const [hover, setHover] = React.useState<number | null>(null);
  React.useLayoutEffect(() => {
    const el = tip.ref.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setWidth(el.clientWidth));
    observer.observe(el);
    return () => observer.disconnect();
  }, [tip.ref]);

  const plotW = Math.max(10, width - PAD.left - PAD.right);
  const plotH = HEIGHT - PAD.top - PAD.bottom;
  const max = niceMax(Math.max(0, ...points.map((p) => Math.max(p.download, p.upload))));
  const x = (i: number) =>
    PAD.left + (points.length > 1 ? (i / (points.length - 1)) * plotW : plotW / 2);
  const y = (v: number) => PAD.top + plotH - (v / max) * plotH;
  const path = (key: 'download' | 'upload') =>
    points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p[key]).toFixed(1)}`).join('');
  const labels = Math.max(2, Math.min(points.length, Math.floor(plotW / 110)));
  const ticks = [
    ...new Set(
      Array.from({ length: labels }, (_, i) =>
        Math.round((i * (points.length - 1)) / Math.max(1, labels - 1)),
      ),
    ),
  ];

  const point = (i: number) => {
    setHover(i);
    // 放在十字线旁边，不挡住峰值和上方的按钮
    tip.setTip({
      x: x(i) + (x(i) > width / 2 ? -90 : 90),
      y: 130,
      title: formatSlot(points[i].start, step),
      point: points[i],
    });
  };
  const move = (e: React.MouseEvent) => {
    const box = e.currentTarget.getBoundingClientRect();
    const ratio = (e.clientX - box.left - PAD.left) / plotW;
    point(Math.min(points.length - 1, Math.max(0, Math.round(ratio * (points.length - 1)))));
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    const by = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (by) point(Math.min(points.length - 1, Math.max(0, (hover ?? points.length - 1) + by)));
    else if (e.key === 'Enter' && hover !== null) onSelect(points[hover]);
    else return;
    e.preventDefault();
  };
  const leave = () => {
    setHover(null);
    tip.hide();
  };

  return (
    <div className={s.chart} ref={tip.ref}>
      <div className={s.lineLegend}>
        <span>
          <i className={s.dotDown} /> {t('Download')}
        </span>
        <span>
          <i className={s.dotUp} /> {t('Upload')}
        </span>
      </div>
      <div
        className={s.line}
        role="slider"
        tabIndex={0}
        aria-label={t('history_title')}
        aria-valuemin={0}
        aria-valuemax={points.length - 1}
        aria-valuenow={hover ?? points.length - 1}
        aria-valuetext={
          hover !== null && points[hover]
            ? `${formatSlot(points[hover].start, step)}: ↓ ${formatBytes(points[hover].download)}, ↑ ${formatBytes(points[hover].upload)}`
            : undefined
        }
        onMouseMove={move}
        onMouseLeave={leave}
        onBlur={leave}
        onKeyDown={onKeyDown}
        onClick={() => hover !== null && onSelect(points[hover])}
      >
        <svg width={width} height={HEIGHT} aria-hidden>
          {[0, 0.25, 0.5, 0.75, 1].map((f) => (
            <g key={f}>
              <line
                className={s.grid}
                x1={PAD.left}
                x2={width - PAD.right}
                y1={y(f * max)}
                y2={y(f * max)}
              />
              <text x={PAD.left - 8} y={y(f * max) + 4} textAnchor="end">
                {formatBytes(f * max)}
              </text>
            </g>
          ))}
          {ticks.map((i, n) => (
            <text
              key={i}
              x={x(i)}
              y={HEIGHT - 6}
              textAnchor={n === 0 ? 'start' : n === ticks.length - 1 ? 'end' : 'middle'}
            >
              {step === '1d'
                ? formatDay(dateOf(points[i].start))
                : formatSlot(points[i].start, step)}
            </text>
          ))}
          {points.length > 1 ? (
            <>
              <path className={s.lineDown} d={path('download')} />
              <path className={s.lineUp} d={path('upload')} />
            </>
          ) : null}
          {hover !== null && points[hover] ? (
            <>
              <line
                className={s.cross}
                x1={x(hover)}
                x2={x(hover)}
                y1={PAD.top}
                y2={PAD.top + plotH}
              />
              <circle className={s.markDown} cx={x(hover)} cy={y(points[hover].download)} r={4} />
              <circle className={s.markUp} cx={x(hover)} cy={y(points[hover].upload)} r={4} />
            </>
          ) : null}
        </svg>
      </div>
      {tip.node}
    </div>
  );
}
