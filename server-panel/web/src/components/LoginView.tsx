import { FormEvent, useId, useState } from 'react';

import { ApiHttpError, ServerApiClient } from '~/api/client';
import { ThemeMode } from '~/auth/storage';
import { useI18n } from '~/i18n/messages';

export function LoginView({
  client,
  theme,
  onToggleTheme,
  onSignedIn,
}: {
  client: ServerApiClient;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onSignedIn: () => void;
}) {
  const { locale, setLocale, t } = useI18n();
  const passwordId = useId();
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await client.login(password);
      onSignedIn();
    } catch (err: unknown) {
      if (err instanceof ApiHttpError && err.isUnauthorized) {
        setError(t.login.wrongPassword);
      } else if (err instanceof ApiHttpError && err.status === 429) {
        setError(t.login.tooMany);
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
          <h1 className="brand-title" style={{ margin: 0 }}>
            <img src="favicon.svg" alt="" className="brand-icon" />
            <span>{t.appTitle}</span>
          </h1>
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

        {error ? (
          <div className="notice notice-danger" role="alert">
            {error}
          </div>
        ) : null}

        <div className="form-field">
          <label htmlFor={passwordId} className="form-label">
            {t.login.password}
          </label>
          <input
            id={passwordId}
            type="password"
            className="input mono"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
          <span className="form-hint">{t.login.forgot}</span>
        </div>

        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? t.login.signingIn : t.login.submit}
        </button>
      </form>
    </main>
  );
}
