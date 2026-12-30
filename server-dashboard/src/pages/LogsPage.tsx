import { useEffect, useId, useMemo, useRef, useState } from 'react';

import { LogMessage, ServerApiClient } from '~/api/client';
import { useI18n } from '~/i18n/messages';

interface LogEntry extends LogMessage {
  id: number;
  time: string;
}

const MAX_LOGS = 400;

export function LogsPage({ client }: { client: ServerApiClient }) {
  const { t } = useI18n();
  const levelId = useId();
  const filterId = useId();

  const [level, setLevel] = useState<'debug' | 'info' | 'warning' | 'error'>('info');
  const [filterText, setFilterText] = useState('');
  const [paused, setPaused] = useState(false);
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const seqRef = useRef(1);

  useEffect(() => {
    const unsubscribe = client.subscribeWebSocket<LogMessage>('/logs', { level }, (msg) => {
      if (pausedRef.current) return;
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, '0');
      const time = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
      setEntries((prev) => {
        const next: LogEntry = {
          id: seqRef.current++,
          time,
          type: msg.type,
          payload: msg.payload,
        };
        const merged = [...prev, next];
        return merged.length > MAX_LOGS ? merged.slice(merged.length - MAX_LOGS) : merged;
      });
    });
    return unsubscribe;
  }, [client, level]);

  const visible = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) => e.payload.toLowerCase().includes(q) || e.type.toLowerCase().includes(q),
    );
  }, [entries, filterText]);

  const badgeClassForLevel = (lvl: LogMessage['type']) => {
    if (lvl === 'error') return 'badge badge-danger';
    if (lvl === 'warning') return 'badge badge-warn';
    return 'badge';
  };

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">{t.logs.title}</h1>
        <div className="page-actions">
          <label htmlFor={levelId} className="form-label">
            {t.logs.levelLabel}
          </label>
          <select
            id={levelId}
            className="select"
            style={{ width: 116 }}
            value={level}
            onChange={(e) => setLevel(e.target.value as 'debug' | 'info' | 'warning' | 'error')}
          >
            <option value="debug">debug</option>
            <option value="info">info</option>
            <option value="warning">warning</option>
            <option value="error">error</option>
          </select>

          <label
            htmlFor={filterId}
            className="form-label"
            style={{ position: 'absolute', left: -9999 }}
          >
            {t.logs.filterPlaceholder}
          </label>
          <input
            id={filterId}
            type="search"
            className="input"
            style={{ width: 220 }}
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder={t.logs.filterPlaceholder}
          />

          <button type="button" className="btn" onClick={() => setPaused((p) => !p)}>
            {paused ? t.logs.resume : t.logs.pause}
          </button>

          <button type="button" className="btn" onClick={() => setEntries([])}>
            {t.logs.clear}
          </button>
        </div>
      </div>

      <div className="panel">
        {visible.length === 0 ? (
          <div className="panel-body" style={{ color: 'var(--text-muted)' }}>
            {t.logs.empty}
          </div>
        ) : (
          <div className="log-list">
            {visible.map((entry) => (
              <div key={entry.id} className="log-row">
                <span style={{ color: 'var(--text-muted)' }}>{entry.time}</span>
                <span>
                  <span className={badgeClassForLevel(entry.type)}>{entry.type}</span>
                </span>
                <span style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {entry.payload}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
