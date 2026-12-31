import { useState } from 'react';

import { PanelStatus, ServerApiClient, ServiceAction } from '~/api/client';
import { ConfirmDialog } from '~/components/ConfirmDialog';
import { useI18n } from '~/i18n/messages';

/** Starts, stops and restarts the core. It works while the core is down. */
export function ServicePanel({
  client,
  status,
  onChanged,
}: {
  client: ServerApiClient;
  status: PanelStatus | null;
  onChanged: () => Promise<void>;
}) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<'stop' | 'restart' | null>(null);

  const run = async (action: ServiceAction) => {
    setConfirm(null);
    setBusy(true);
    setError(null);
    try {
      await client.controlService(action);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      await onChanged();
      setBusy(false);
    }
  };

  const service = status?.service;
  const state = service?.state ?? '';
  const running = state === 'active';
  const label = (t.service.states as Record<string, string>)[state] ?? (state || '—');

  return (
    <section className="panel" aria-labelledby="service-heading">
      <div className="panel-header">
        <span id="service-heading">{t.service.title}</span>
        <span
          className={`badge ${running ? 'badge-ok' : state === 'failed' ? 'badge-danger' : 'badge-warn'}`}
          role="status"
        >
          {label}
        </span>
      </div>
      <div className="panel-body">
        {status?.error ? <div className="notice notice-danger">{status.error}</div> : null}
        {status && !status.core ? (
          <div className="notice notice-danger">{t.service.missing}</div>
        ) : null}
        {error ? (
          <div className="notice notice-danger" role="alert" style={{ whiteSpace: 'pre-wrap' }}>
            {error}
          </div>
        ) : null}
        <div className="toolbar-row">
          {running ? null : (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !service}
              onClick={() => void run('start')}
            >
              {t.service.start}
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={busy || !service}
            onClick={() => (running ? setConfirm('restart') : void run('restart'))}
          >
            {busy ? t.service.working : t.service.restart}
          </button>
          <button
            type="button"
            className="btn btn-danger"
            disabled={busy || !service || state === 'inactive'}
            onClick={() => setConfirm('stop')}
          >
            {t.service.stop}
          </button>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={service?.enabled ?? false}
              disabled={busy || !service}
              onChange={(e) => void run(e.target.checked ? 'enable' : 'disable')}
            />
            <span>{t.service.enabled}</span>
          </label>
        </div>
      </div>
      {confirm ? (
        <ConfirmDialog
          title={t.service[confirm]}
          message={confirm === 'stop' ? t.service.confirmStop : t.service.confirmRestart}
          danger={confirm === 'stop'}
          onCancel={() => setConfirm(null)}
          onConfirm={() => void run(confirm)}
        />
      ) : null}
    </section>
  );
}
