import { useCallback, useEffect, useId, useState } from 'react';

import { ServerApiClient, StatsHistoryKeyTotal, StatsHistoryResponse } from '~/api/client';
import { ConfirmDialog } from '~/components/ConfirmDialog';
import { useI18n } from '~/i18n/messages';
import { formatBytes, formatShortTime } from '~/utils/format';

export function TrafficPage({
  client,
  statsHistoryEnabledInYaml,
}: {
  client: ServerApiClient;
  statsHistoryEnabledInYaml: boolean;
}) {
  const { t } = useI18n();
  const rankingHeadingId = useId();
  const seriesHeadingId = useId();
  const [by, setBy] = useState<'users' | 'inbounds'>('users');
  const [step, setStep] = useState<'5m' | '1h' | '1d'>('1h');
  const [scope, setScope] = useState<'all' | 'runtime'>('all');
  const [selectedKey, setSelectedKey] = useState<string>('');
  const [ranking, setRanking] = useState<StatsHistoryKeyTotal[]>([]);
  const [series, setSeries] = useState<StatsHistoryResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const loadHistory = useCallback(async () => {
    setError(null);
    try {
      const overview = await client.getStatsHistory({ scope, step, by });
      setRanking(overview.keys ?? []);
      if (selectedKey) {
        const detail = await client.getStatsHistory({
          scope,
          step,
          by,
          key: selectedKey,
        });
        setSeries(detail);
      } else {
        setSeries(overview);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [client, scope, step, by, selectedKey]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const points = series?.points ?? [];
  const maxPointTotal = points.reduce((max, p) => Math.max(max, p.upload + p.download), 1);

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">{t.traffic.title}</h1>
        <div className="page-actions">
          <div className="segmented" role="group" aria-label="Traffic dimension">
            <button
              type="button"
              aria-pressed={by === 'users'}
              onClick={() => {
                setBy('users');
                setSelectedKey('');
              }}
            >
              {t.traffic.dimUsers}
            </button>
            <button
              type="button"
              aria-pressed={by === 'inbounds'}
              onClick={() => {
                setBy('inbounds');
                setSelectedKey('');
              }}
            >
              {t.traffic.dimInbounds}
            </button>
          </div>

          <div className="segmented" role="group" aria-label="Time step">
            <button type="button" aria-pressed={step === '5m'} onClick={() => setStep('5m')}>
              {t.traffic.step5m}
            </button>
            <button type="button" aria-pressed={step === '1h'} onClick={() => setStep('1h')}>
              {t.traffic.step1h}
            </button>
            <button type="button" aria-pressed={step === '1d'} onClick={() => setStep('1d')}>
              {t.traffic.step1d}
            </button>
          </div>

          <div className="segmented" role="group" aria-label="History scope">
            <button type="button" aria-pressed={scope === 'all'} onClick={() => setScope('all')}>
              {t.traffic.scopeAll}
            </button>
            <button
              type="button"
              aria-pressed={scope === 'runtime'}
              onClick={() => setScope('runtime')}
            >
              {t.traffic.scopeRuntime}
            </button>
          </div>

          <button type="button" className="btn btn-danger" onClick={() => setConfirmClear(true)}>
            {t.traffic.clearHistory}
          </button>
        </div>
      </div>

      {(!statsHistoryEnabledInYaml || (series && !series.enabled)) && (
        <div className="notice notice-warn">{t.traffic.disabledNotice}</div>
      )}

      {error ? (
        <div className="notice notice-danger" role="alert">
          {error}
        </div>
      ) : null}

      <section className="panel" aria-labelledby={rankingHeadingId}>
        <div className="panel-header">
          <span id={rankingHeadingId}>{t.traffic.rankingTitle}</span>
          {selectedKey ? (
            <button type="button" className="btn btn-sm" onClick={() => setSelectedKey('')}>
              {t.traffic.allFilter}
            </button>
          ) : null}
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t.traffic.colKey}</th>
                <th>{t.traffic.colUpload}</th>
                <th>{t.traffic.colDownload}</th>
                <th>{t.traffic.colTotal}</th>
                <th>{t.traffic.colConns}</th>
              </tr>
            </thead>
            <tbody>
              {ranking.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty-cell">
                    {t.traffic.emptyKeys}
                  </td>
                </tr>
              ) : (
                ranking.map((item) => {
                  const active = selectedKey === item.key;
                  return (
                    <tr
                      key={item.key}
                      onClick={() => setSelectedKey(active ? '' : item.key)}
                      style={{
                        cursor: 'pointer',
                        background: active ? 'var(--surface-subtle)' : undefined,
                      }}
                    >
                      <td className="mono" style={{ fontWeight: active ? 700 : 500 }}>
                        {item.key}
                      </td>
                      <td className="mono">{formatBytes(item.upload)}</td>
                      <td className="mono">{formatBytes(item.download)}</td>
                      <td className="mono">{formatBytes(item.upload + item.download)}</td>
                      <td>{item.connections}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel" aria-labelledby={seriesHeadingId}>
        <div className="panel-header">
          <span id={seriesHeadingId}>
            {t.traffic.seriesTitle}
            {selectedKey ? `: ${selectedKey}` : ` (${t.traffic.allFilter})`}
          </span>
          <span className="mono form-hint">
            ↑ {formatBytes(series?.upload ?? 0)} / ↓ {formatBytes(series?.download ?? 0)}
          </span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t.traffic.colPeriod}</th>
                <th>{t.traffic.colUpload}</th>
                <th>{t.traffic.colDownload}</th>
                <th>{t.traffic.colTotal}</th>
                <th style={{ width: '28%' }}>{t.traffic.colRelative}</th>
                <th>{t.traffic.colConns}</th>
              </tr>
            </thead>
            <tbody>
              {points.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    {t.traffic.emptyPoints}
                  </td>
                </tr>
              ) : (
                points.map((pt) => {
                  const tot = pt.upload + pt.download;
                  const pct = Math.max(2, Math.round((tot / maxPointTotal) * 100));
                  return (
                    <tr key={pt.start}>
                      <td className="mono">{formatShortTime(pt.start)}</td>
                      <td className="mono">{formatBytes(pt.upload)}</td>
                      <td className="mono">{formatBytes(pt.download)}</td>
                      <td className="mono">{formatBytes(tot)}</td>
                      <td>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${pct}%` }} />
                        </div>
                      </td>
                      <td>{pt.connections}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {confirmClear ? (
        <ConfirmDialog
          title={t.traffic.confirmClearTitle}
          message={t.traffic.confirmClearBody}
          onCancel={() => setConfirmClear(false)}
          onConfirm={async () => {
            setConfirmClear(false);
            try {
              await client.clearStatsHistory();
              await loadHistory();
            } catch (err: unknown) {
              setError(err instanceof Error ? err.message : String(err));
            }
          }}
        />
      ) : null}
    </div>
  );
}
