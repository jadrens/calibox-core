import * as React from 'react';

import { t } from '~/misc/i18n';
import type { TrafficPoint } from '~/modules/stats/hooks';
import { formatBytes } from '~/modules/stats/utils';

import s from './TrafficChart.module.scss';

type Props = {
  samples: TrafficPoint[];
  latestDown: number;
  latestUp: number;
  peakDown: number;
  peakUp: number;
  maxPoints?: number;
};

const WIDTH = 600;
const HEIGHT = 120;
const TOP_PAD = 8;
const BOTTOM_PAD = 6;
const PLOT_HEIGHT = HEIGHT - TOP_PAD - BOTTOM_PAD;

function buildPaths(
  values: number[],
  yMax: number,
  maxPoints: number,
): { line: string; area: string } {
  if (values.length < 2 || yMax <= 0 || maxPoints < 2) {
    return { line: '', area: '' };
  }
  const stepX = WIDTH / (maxPoints - 1);
  const startOffset = maxPoints - values.length;
  const baselineY = HEIGHT - BOTTOM_PAD;

  let line = '';
  let firstX = 0;
  let lastX = 0;

  for (let i = 0; i < values.length; i++) {
    const raw = values[i];
    const v = Number.isFinite(raw) ? Math.max(0, raw) : 0;
    const x = (startOffset + i) * stepX;
    const y = baselineY - Math.min(1, v / yMax) * PLOT_HEIGHT;
    const cmd = i === 0 ? 'M' : 'L';
    line += `${cmd}${x.toFixed(1)},${y.toFixed(1)} `;
    if (i === 0) firstX = x;
    if (i === values.length - 1) lastX = x;
  }

  const trimmed = line.trim();
  const area = `${trimmed} L${lastX.toFixed(1)},${baselineY.toFixed(1)} L${firstX.toFixed(1)},${baselineY.toFixed(1)} Z`;
  return { line: trimmed, area };
}

export function TrafficChart({
  samples,
  latestDown,
  latestUp,
  peakDown,
  peakUp,
  maxPoints = 60,
}: Props) {
  const uid = React.useId().replace(/:/g, '');
  const downGradId = `stats-dl-${uid}`;
  const upGradId = `stats-ul-${uid}`;

  const { downPaths, upPaths, yMax } = React.useMemo(() => {
    let maxSample = 0;
    const downs: number[] = [];
    const ups: number[] = [];
    for (const pt of samples) {
      const d = Number.isFinite(pt.down) ? Math.max(0, pt.down) : 0;
      const u = Number.isFinite(pt.up) ? Math.max(0, pt.up) : 0;
      downs.push(d);
      ups.push(u);
      if (d > maxSample) maxSample = d;
      if (u > maxSample) maxSample = u;
    }
    const ceiling = maxSample > 0 ? Math.max(1024, Math.ceil(maxSample * 1.15)) : 1024;
    return {
      downPaths: buildPaths(downs, ceiling, maxPoints),
      upPaths: buildPaths(ups, ceiling, maxPoints),
      yMax: ceiling,
    };
  }, [samples, maxPoints]);

  const hasChart = samples.length >= 2;
  const baselineY = HEIGHT - BOTTOM_PAD;
  const midY = TOP_PAD + PLOT_HEIGHT * 0.5;

  return (
    <section className={s.card} aria-label={t('realtime_traffic')}>
      <div className={s.header}>
        <div className={s.titleGroup}>
          <h2 className={s.title}>{t('realtime_traffic')}</h2>
          <span className={s.windowChip}>
            {t('last_n_seconds', { seconds: String(maxPoints) })}
          </span>
        </div>

        <div className={s.legend}>
          <span className={s.legendItem}>
            <span className={s.dotDown} aria-hidden />
            <span>{t('Download')}</span>
            <span className={s.legendValue}>{formatBytes(latestDown)}/s</span>
            {peakDown > 0 ? (
              <span className={s.legendPeak}>
                ({t('memory_peak')}: {formatBytes(peakDown)}/s)
              </span>
            ) : null}
          </span>
          <span className={s.legendItem}>
            <span className={s.dotUp} aria-hidden />
            <span>{t('Upload')}</span>
            <span className={s.legendValue}>{formatBytes(latestUp)}/s</span>
            {peakUp > 0 ? (
              <span className={s.legendPeak}>
                ({t('memory_peak')}: {formatBytes(peakUp)}/s)
              </span>
            ) : null}
          </span>
        </div>
      </div>

      <div className={s.chartWrap}>
        <span className={s.scaleLabel}>{formatBytes(yMax)}/s</span>
        <svg
          className={s.svg}
          viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id={downGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--color-success)" stopOpacity="0.28" />
              <stop offset="100%" stopColor="var(--color-success)" stopOpacity="0.02" />
            </linearGradient>
            <linearGradient id={upGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--md-sys-color-primary)" stopOpacity="0.24" />
              <stop offset="100%" stopColor="var(--md-sys-color-primary)" stopOpacity="0.02" />
            </linearGradient>
          </defs>

          <line
            x1="0"
            y1={TOP_PAD}
            x2={WIDTH}
            y2={TOP_PAD}
            className={s.gridLine}
            vectorEffect="non-scaling-stroke"
          />
          <line
            x1="0"
            y1={midY}
            x2={WIDTH}
            y2={midY}
            className={s.gridLine}
            vectorEffect="non-scaling-stroke"
          />
          <line
            x1="0"
            y1={baselineY}
            x2={WIDTH}
            y2={baselineY}
            className={s.gridLine}
            vectorEffect="non-scaling-stroke"
          />

          {hasChart && downPaths.area ? (
            <path d={downPaths.area} fill={`url(#${downGradId})`} />
          ) : null}
          {hasChart && upPaths.area ? <path d={upPaths.area} fill={`url(#${upGradId})`} /> : null}
          {hasChart && downPaths.line ? (
            <path
              d={downPaths.line}
              fill="none"
              stroke="var(--color-success)"
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
              vectorEffect="non-scaling-stroke"
            />
          ) : null}
          {hasChart && upPaths.line ? (
            <path
              d={upPaths.line}
              fill="none"
              stroke="var(--md-sys-color-primary)"
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
              vectorEffect="non-scaling-stroke"
            />
          ) : null}
        </svg>

        {!hasChart ? <div className={s.emptyOverlay}>{t('stats_chart_waiting')}</div> : null}
      </div>
    </section>
  );
}
