import { FormEvent, useId, useState } from 'react';

import { ApiHttpError, ConfigFileSnapshot, ServerApiClient } from '~/api/client';
import {
  AuthSession,
  loadSavedBaseUrl,
  normalizeApiBaseUrl,
  saveAuthSession,
  ThemeMode,
} from '~/auth/storage';
import { useI18n } from '~/i18n/messages';

export function LoginView({
  theme,
  onToggleTheme,
  onConnected,
}: {
  theme: ThemeMode;
  onToggleTheme: () => void;
  onConnected: (session: AuthSession, initialFile: ConfigFileSnapshot, version: string) => void;
}) {
  const { locale, setLocale, t } = useI18n();
  const baseId = useId();
  const secretId = useId();
  const rememberId = useId();

  const [baseUrl, setBaseUrl] = useState(() => loadSavedBaseUrl());
  const [secret, setSecret] = useState('');
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedSecret = secret.trim();
    if (!trimmedSecret) {
      setError(t.login.errSecretRequired);
      return;
    }

    let normalizedBase: string;
    try {
      normalizedBase = normalizeApiBaseUrl(baseUrl);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
      return;
    }

    setBusy(true);
    try {
      const probeClient = new ServerApiClient(normalizedBase, trimmedSecret);
      const ver = await probeClient.getVersion();
      const fileSnap = await probeClient.getConfigFile();
      const saved = saveAuthSession({
        baseUrl: normalizedBase,
        secret: trimmedSecret,
        remember,
      });
      onConnected(saved, fileSnap, ver.version);
    } catch (err: unknown) {
      if (err instanceof ApiHttpError) {
        if (err.isUnauthorized) {
          setError(t.login.errUnauthorized);
        } else if (err.isForbidden) {
          setError(t.login.errForbidden);
        } else {
          setError(err.message);
        }
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="login-page">
      <form className="login-box" onSubmit={handleSubmit}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div className="brand-title">
            <img src="favicon.svg" alt="" className="brand-icon" />
            <span>{t.appTitle}</span>
          </div>
          <div className="toolbar-row">
            <button type="button" className="btn btn-sm" onClick={onToggleTheme}>
              {theme === 'dark' ? t.header.themeLight : t.header.themeDark}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}
            >
              {t.header.langSwitch}
            </button>
          </div>
        </div>

        <div>
          <h1 style={{ margin: '0 0 4px', fontSize: 17 }}>{t.login.title}</h1>
          <p className="form-hint" style={{ margin: 0 }}>
            {t.login.subtitle}
          </p>
        </div>

        {error ? (
          <div className="notice notice-danger" role="alert">
            {error}
          </div>
        ) : null}

        <div className="form-field">
          <label htmlFor={baseId} className="form-label">
            {t.login.baseUrlLabel}
          </label>
          <input
            id={baseId}
            type="url"
            className="input mono"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="http://127.0.0.1:19090"
            autoComplete="url"
            required
          />
          <span className="form-hint">{t.login.baseUrlHint}</span>
        </div>

        <div className="form-field">
          <label htmlFor={secretId} className="form-label">
            {t.login.secretLabel}
          </label>
          <input
            id={secretId}
            type="password"
            className="input mono"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            placeholder={t.login.secretPlaceholder}
            autoComplete="current-password"
          />
        </div>

        <div className="form-field">
          <label htmlFor={rememberId} className="checkbox-row">
            <input
              id={rememberId}
              type="checkbox"
              checked={remember}
              onChange={(e) => setRemember(e.target.checked)}
            />
            <span>{t.login.rememberLabel}</span>
          </label>
          <span className="form-hint">{t.login.rememberHint}</span>
        </div>

        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? t.login.connecting : t.login.submit}
        </button>
      </form>
    </main>
  );
}
