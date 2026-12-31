import { FormEvent, useEffect, useId, useState } from 'react';

import { PanelSettings, ServerApiClient } from '~/api/client';
import { useI18n } from '~/i18n/messages';

/** Where the browser finds the panel after a change of its address. */
export function nextAddress(url: string, current: Location): string {
  const next = new URL(url);
  // An address like 0.0.0.0 stands for all of this machine.
  if (['0.0.0.0', '[::]'].includes(next.hostname)) {
    next.hostname = current.hostname;
  }
  return next.toString();
}

export function SettingsPage({ client, version }: { client: ServerApiClient; version: string }) {
  const { t } = useI18n();
  const id = useId();
  const [loaded, setLoaded] = useState<PanelSettings | null>(null);
  const [listen, setListen] = useState('');
  const [cert, setCert] = useState('');
  const [key, setKey] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [movedTo, setMovedTo] = useState<string | null>(null);

  useEffect(() => {
    client
      .getSettings()
      .then((settings) => {
        setLoaded(settings);
        setListen(settings.listen);
        setCert(settings.cert ?? '');
        setKey(settings.key ?? '');
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : String(err)));
  }, [client]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { url } = await client.putSettings({
        listen: listen.trim(),
        cert: cert.trim() || null,
        key: key.trim() || null,
        'new-password': newPassword || null,
        password,
      });
      setMovedTo(nextAddress(url, window.location));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
      setPassword('');
    }
  };

  const text = (
    name: string,
    label: string,
    value: string,
    set: (value: string) => void,
    hint?: string,
    type = 'text',
  ) => (
    <div className="form-field">
      <label htmlFor={`${id}-${name}`} className="form-label">
        {label}
      </label>
      <input
        id={`${id}-${name}`}
        type={type}
        className="input mono"
        value={value}
        onChange={(e) => set(e.target.value)}
        autoComplete={
          type !== 'password' ? 'off' : name === 'new' ? 'new-password' : 'current-password'
        }
        required={name === 'listen' || name === 'password'}
      />
      {hint ? <span className="form-hint">{hint}</span> : null}
    </div>
  );

  return (
    <div className="page-content">
      <div className="page-header">
        <h1 className="page-title">{t.settings.title}</h1>
      </div>
      {error ? (
        <div className="notice notice-danger" role="alert">
          {error}
        </div>
      ) : null}
      {movedTo ? (
        <div className="notice notice-ok" role="status">
          {t.settings.saved} <a href={movedTo}>{movedTo}</a>
        </div>
      ) : null}
      {loaded ? (
        <form className="panel" onSubmit={save}>
          <div className="panel-body">
            {text('listen', t.settings.listen, listen, setListen, t.settings.listenHint)}
            {text('cert', t.settings.cert, cert, setCert, t.settings.certHint)}
            {text('key', t.settings.key, key, setKey)}
            {text(
              'new',
              t.settings.newPassword,
              newPassword,
              setNewPassword,
              t.settings.newPasswordHint,
              'password',
            )}
            {text(
              'password',
              t.settings.password,
              password,
              setPassword,
              t.settings.passwordHint,
              'password',
            )}
            <div className="toolbar-row">
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {t.settings.save}
              </button>
            </div>
          </div>
        </form>
      ) : null}
      {loaded ? (
        <div className="panel">
          <div className="panel-body form-hint">
            calibox-panel {version} · {loaded.core} · {loaded.config} · {loaded.service}
          </div>
        </div>
      ) : null}
    </div>
  );
}
