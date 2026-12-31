import { useEffect, useId, useMemo, useRef, useState } from 'react';

import { JournalLine, ServerApiClient } from '~/api/client';
import { useI18n } from '~/i18n/messages';

type Level = JournalLine['level'];

interface LogEntry extends JournalLine {
  id: number;
}

const MAX_LOGS = 2000;
const RANK: Record<Level, number> = { debug: 0, info: 1, warning: 2, error: 3 };

function clock(time: number): string {
  const date = new Date(time / 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.toLocaleDateString()} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** Reads the journal of the service, so that it also shows why the core did not start. */
export function LogsPage({ client }: { client: ServerApiClient }) {
  const { t } = useI18n();
  const levelId = useId();
  const filterId = useId();

  const [level, setLevel] = useState<Level>('info');
  const [filterText, setFilterText] = useState('');
  const [paused, setPaused] = useState(false);
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const cursorRef = useRef<string | null>(null);
  const seqRef = useRef(1);

  useEffect(() => {
    if (paused) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      try {
        const { lines, cursor } = await client.getLogs(cursorRef.current);
        if (stopped) return;
        cursorRef.current = cursor ?? cursorRef.current;
        setError(null);
        if (lines.length > 0) {
          const added = lines.map((line) => ({ ...line, id: seqRef.current++ }));
          setEntries((prev) => [...prev, ...added].slice(-MAX_LOGS));
        }
      } catch (err: unknown) {
        if (stopped) return;
        setError(err instanceof Error ? err.message : String(err));
      }
      timer = setTimeout(poll, 2000);
    };
    void poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [client, paused]);

  const visible = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return entries.filter(
      (e) => RANK[e.level] >= RANK[level] && (!q || e.text.toLowerCase().includes(q)),
    );
  }, [entries, filterText, level]);

  const badgeClassForLevel = (lvl: Level) => {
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
            onChange={(e) => setLevel(e.target.value as Level)}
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
            className="input filter-input"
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

      {error ? (
        <div className="notice notice-danger" role="alert">
          {error}
        </div>
      ) : null}

      <div className="panel">
        {visible.length === 0 ? (
          <div className="panel-body" style={{ color: 'var(--text-muted)' }}>
            {t.logs.empty}
          </div>
        ) : (
          <div className="log-list">
            {visible.map((entry) => (
              <div key={entry.id} className="log-row">
                <span style={{ color: 'var(--text-muted)' }}>{clock(entry.time)}</span>
                <span>
                  <span className={badgeClassForLevel(entry.level)}>{entry.level}</span>
                </span>
                <span style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{entry.text}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
