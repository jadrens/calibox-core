import { useEffect, useState } from 'react';

import { MemoryTick, RuntimeWarningItem, StatsResponse, TrafficTick } from '~/api/client';
import { useI18n } from '~/i18n/messages';
import { formatBytes, formatRate, formatUptime } from '~/utils/format';

export function OverviewPage({
  version,
  stats,
  traffic,
  memory,
  warnings,
  activeConnectionsCount,
  inboundsCount,
  usersCount,
  revision,
  writable,
}: {
  version: string;
  stats: StatsResponse | null;
  traffic: TrafficTick;
  memory: MemoryTick;
  warnings: RuntimeWarningItem[];
  activeConnectionsCount: number;
  inboundsCount: number;
  usersCount: number;
  revision: string;
  writable: boolean;
}) {
  const { t } = useI18n();
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const upTotal = traffic.upTotal ?? stats?.uploadTotal ?? 0;
  const downTotal = traffic.downTotal ?? stats?.downloadTotal ?? 0;

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">{t.overview.title}</h1>
      </div>

      <div className="metrics-grid">
        <div className="metric-box">
          <span className="metric-label">{t.overview.version}</span>
          <span className="metric-value mono">{version || '—'}</span>
          <span className="metric-sub">
            {t.overview.uptime}: {formatUptime(stats?.startedAt, nowMs)}
          </span>
        </div>

        <div className="metric-box">
          <span className="metric-label">{t.overview.liveTraffic}</span>
          <span className="metric-value">↓ {formatRate(traffic.down)}</span>
          <span className="metric-sub">↑ {formatRate(traffic.up)}</span>
        </div>

        <div className="metric-box">
          <span className="metric-label">{t.overview.totalTraffic}</span>
          <span className="metric-value">↓ {formatBytes(downTotal)}</span>
          <span className="metric-sub">↑ {formatBytes(upTotal)}</span>
        </div>

        <div className="metric-box">
          <span className="metric-label">{t.overview.memory}</span>
          <span className="metric-value">{formatBytes(memory.inuse)}</span>
          <span className="metric-sub">
            {t.overview.osLimit}: {memory.oslimit > 0 ? formatBytes(memory.oslimit) : '∞'}
          </span>
        </div>

        <div className="metric-box">
          <span className="metric-label">{t.overview.activeConns}</span>
          <span className="metric-value">{activeConnectionsCount}</span>
          <span className="metric-sub">
            {t.overview.closedConns}: {stats?.closedConnections ?? 0}
          </span>
        </div>

        <div className="metric-box">
          <span className="metric-label">{t.overview.configFile}</span>
          <span className="metric-value">
            <span className={`badge ${writable ? 'badge-ok' : 'badge-warn'}`}>
              {writable ? t.overview.writable : t.overview.readOnly}
            </span>
          </span>
          <span className="metric-sub mono">
            {revision ? revision.slice(0, 12) : '—'} · {inboundsCount}{' '}
            {t.overview.inboundsCount.toLowerCase()} · {usersCount}{' '}
            {t.overview.usersCount.toLowerCase()}
          </span>
        </div>
      </div>

      <section className="panel panel-embedded-cards" aria-labelledby="warnings-heading">
        <div className="panel-header">
          <span id="warnings-heading">{t.overview.warningsTitle}</span>
          <span className={`badge ${warnings.length > 0 ? 'badge-warn' : 'badge-ok'}`}>
            {warnings.length}
          </span>
        </div>
        {warnings.length === 0 ? (
          <div className="panel-body" style={{ color: 'var(--text-muted)' }}>
            {t.overview.noWarnings}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table data-table-cards">
              <thead>
                <tr>
                  <th>{t.overview.colCode}</th>
                  <th>{t.overview.colTarget}</th>
                  <th>{t.overview.colAction}</th>
                  <th>{t.overview.colCaps}</th>
                  <th>{t.overview.colMessage}</th>
                </tr>
              </thead>
              <tbody>
                {warnings.map((w, idx) => (
                  <tr key={`${w.code}-${w.target}-${idx}`}>
                    <td
                      className="mono card-cell-title card-cell-title-labeled"
                      data-label={t.overview.colCode}
                    >
                      <span className="badge badge-warn">{w.code}</span>
                    </td>
                    <td className="mono" data-label={t.overview.colTarget}>
                      {w.target}
                    </td>
                    <td className="mono" data-label={t.overview.colAction}>
                      <span>
                        {w.action}
                        {w.from && w.to ? ` (${w.from} → ${w.to})` : ''}
                      </span>
                    </td>
                    <td data-label={t.overview.colCaps}>
                      <div className="badge-list">
                        {(w['required-caps'] ?? []).map((cap) => (
                          <span key={cap} className="badge">
                            {cap}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td data-label={t.overview.colMessage}>{w.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
