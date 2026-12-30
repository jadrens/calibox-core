import { useId, useMemo, useState } from 'react';

import { ConnectionItem, ServerApiClient } from '~/api/client';
import { ConfirmDialog } from '~/components/ConfirmDialog';
import { useI18n } from '~/i18n/messages';
import { formatBytes } from '~/utils/format';

export function ConnectionsPage({
  client,
  connections,
  onRefreshConnections,
}: {
  client: ServerApiClient;
  connections: ConnectionItem[];
  onRefreshConnections: () => Promise<void>;
}) {
  const { t } = useI18n();
  const filterId = useId();
  const [query, setQuery] = useState('');
  const [confirmCloseAll, setConfirmCloseAll] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return connections;
    return connections.filter((c) => {
      const m = c.metadata;
      const hay = [
        m.user ?? '',
        m.inboundName ?? m.type,
        m.network,
        m.sourceIP,
        m.sourcePort,
        m.host,
        m.sniffHost ?? '',
        m.destinationIP,
        m.destinationPort,
        c.chains.join(' '),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [connections, query]);

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">
          {t.connections.title} ({filtered.length})
        </h1>
        <div className="page-actions">
          <label
            htmlFor={filterId}
            className="form-label"
            style={{ position: 'absolute', left: -9999 }}
          >
            {t.connections.filterPlaceholder}
          </label>
          <input
            id={filterId}
            type="search"
            className="input"
            style={{ width: 260 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.connections.filterPlaceholder}
          />
          <button
            type="button"
            className="btn btn-danger"
            disabled={connections.length === 0}
            onClick={() => setConfirmCloseAll(true)}
          >
            {t.connections.closeAll}
          </button>
        </div>
      </div>

      <div className="panel">
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t.connections.colUser}</th>
                <th>{t.connections.colInbound}</th>
                <th>{t.connections.colNet}</th>
                <th>{t.connections.colSource}</th>
                <th>{t.connections.colTarget}</th>
                <th>{t.connections.colTraffic}</th>
                <th>{t.connections.colRule}</th>
                <th>{t.connections.colAction}</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="empty-cell">
                    {t.connections.empty}
                  </td>
                </tr>
              ) : (
                filtered.map((c) => {
                  const m = c.metadata;
                  const targetHost = m.host || m.sniffHost || m.destinationIP;
                  const target = `${targetHost}:${m.destinationPort}`;
                  const source = `${m.sourceIP}:${m.sourcePort}`;
                  return (
                    <tr key={c.id}>
                      <td className="mono">{m.user ?? '—'}</td>
                      <td className="mono">{m.inboundName || m.type}</td>
                      <td>
                        <span className="badge">
                          {m.network}
                          {m.protocol ? `/${m.protocol}` : ''}
                        </span>
                      </td>
                      <td className="mono">{source}</td>
                      <td className="mono">{target}</td>
                      <td className="mono">
                        ↑ {formatBytes(c.upload)} / ↓ {formatBytes(c.download)}
                      </td>
                      <td className="mono">
                        {c.chains[0] ?? 'DIRECT'}
                        {c.rule ? ` (${c.rule})` : ''}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={async () => {
                            try {
                              await client.closeConnection(c.id);
                              await onRefreshConnections();
                            } catch {}
                          }}
                        >
                          {t.connections.closeOne}
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {confirmCloseAll ? (
        <ConfirmDialog
          title={t.connections.confirmCloseAllTitle}
          message={t.connections.confirmCloseAllBody}
          onCancel={() => setConfirmCloseAll(false)}
          onConfirm={async () => {
            setConfirmCloseAll(false);
            try {
              await client.closeAllConnections();
              await onRefreshConnections();
            } catch {}
          }}
        />
      ) : null}
    </div>
  );
}
