import { useCallback, useEffect, useMemo, useState } from 'react';

import {
  ApiHttpError,
  ConfigFileSnapshot,
  ConnectionsSnapshot,
  MemoryTick,
  RuntimeWarningItem,
  ServerApiClient,
  StatsResponse,
  TrafficTick,
  UserRuntimeSnapshot,
} from '~/api/client';
import {
  AuthSession,
  clearAuthSession,
  loadAuthSession,
  loadLocale,
  loadTheme,
  Locale,
  saveLocale,
  saveTheme,
  ThemeMode,
} from '~/auth/storage';
import { DiffSaveModal } from '~/components/DiffSaveModal';
import { LoginView } from '~/components/LoginView';
import { ShareModal } from '~/components/ShareModal';
import { I18nProvider, MESSAGES } from '~/i18n/messages';
import { ConfigPage } from '~/pages/ConfigPage';
import { ConnectionsPage } from '~/pages/ConnectionsPage';
import { InboundsPage } from '~/pages/InboundsPage';
import { LogsPage } from '~/pages/LogsPage';
import { OverviewPage } from '~/pages/OverviewPage';
import { TrafficPage } from '~/pages/TrafficPage';
import { UsersPage } from '~/pages/UsersPage';
import { inspectConfig } from '~/yaml/document';

type PageKey = 'overview' | 'inbounds' | 'users' | 'traffic' | 'connections' | 'logs' | 'config';

export function App() {
  const [locale, setLocaleState] = useState<Locale>(() => loadLocale());
  const [theme, setThemeState] = useState<ThemeMode>(() => loadTheme());
  const [session, setSession] = useState<AuthSession | null>(() => loadAuthSession());
  const [activePage, setActivePage] = useState<PageKey>('overview');

  const [version, setVersion] = useState('');
  const [configSnap, setConfigSnap] = useState<ConfigFileSnapshot | null>(null);
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [warnings, setWarnings] = useState<RuntimeWarningItem[]>([]);
  const [runtimeUsers, setRuntimeUsers] = useState<Record<string, UserRuntimeSnapshot>>({});
  const [connectionsSnap, setConnectionsSnap] = useState<ConnectionsSnapshot | null>(null);
  const [traffic, setTraffic] = useState<TrafficTick>({ up: 0, down: 0 });
  const [memory, setMemory] = useState<MemoryTick>({ inuse: 0, oslimit: 0 });
  const [bootError, setBootError] = useState<string | null>(null);

  const [stagedYaml, setStagedYaml] = useState<string | null>(null);
  const [shareTarget, setShareTarget] = useState<{
    inboundName?: string;
    userName?: string;
  } | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    saveLocale(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      saveTheme(next);
      return next;
    });
  }, []);

  const client = useMemo(
    () => (session ? new ServerApiClient(session.baseUrl, session.secret) : null),
    [session],
  );

  const handleDisconnect = useCallback(() => {
    clearAuthSession();
    setSession(null);
    setConfigSnap(null);
    setStagedYaml(null);
    setBootError(null);
  }, []);

  const reloadConfigFromDisk = useCallback(async () => {
    if (!client) return;
    const snap = await client.getConfigFile();
    setConfigSnap(snap);
  }, [client]);

  const refreshSnapshots = useCallback(async () => {
    if (!client) return;
    try {
      const [ver, file, st, warn, usr] = await Promise.all([
        client.getVersion(),
        client.getConfigFile(),
        client.getStats('all').catch(() => null),
        client.getWarnings().catch(() => ({ warnings: [] })),
        client.getUsers().catch(() => ({ users: {} })),
      ]);
      setVersion(ver.version);
      setConfigSnap(file);
      if (st) setStats(st);
      setWarnings(warn.warnings ?? []);
      setRuntimeUsers(usr.users ?? {});
      setBootError(null);
    } catch (err: unknown) {
      if (err instanceof ApiHttpError && (err.isUnauthorized || err.isForbidden)) {
        handleDisconnect();
      } else {
        setBootError(err instanceof Error ? err.message : String(err));
      }
    }
  }, [client, handleDisconnect]);

  const refreshRuntimeOnly = useCallback(async () => {
    if (!client) return;
    try {
      const [st, warn, usr] = await Promise.all([
        client.getStats('all').catch(() => null),
        client.getWarnings().catch(() => ({ warnings: [] })),
        client.getUsers().catch(() => ({ users: {} })),
      ]);
      if (st) setStats(st);
      setWarnings(warn.warnings ?? []);
      setRuntimeUsers(usr.users ?? {});
    } catch {}
  }, [client]);

  const refreshConnectionsOnce = useCallback(async () => {
    if (!client) return;
    try {
      const snap = await client.getConnectionsSnapshot();
      setConnectionsSnap(snap);
    } catch {}
  }, [client]);

  useEffect(() => {
    if (!client) return;
    void refreshSnapshots();
    const poll = setInterval(() => {
      void refreshRuntimeOnly();
    }, 5000);
    return () => clearInterval(poll);
  }, [client, refreshSnapshots, refreshRuntimeOnly]);

  useEffect(() => {
    if (!client) return;
    const stopTraffic = client.subscribeWebSocket<TrafficTick>(
      '/traffic',
      { interval: 1000 },
      (tick) => setTraffic(tick),
    );
    const stopMemory = client.subscribeWebSocket<MemoryTick>('/memory', {}, (mem) =>
      setMemory(mem),
    );
    const stopConnections = client.subscribeWebSocket<ConnectionsSnapshot>(
      '/connections',
      { interval: 1000 },
      (snap) => setConnectionsSnap(snap),
    );
    return () => {
      stopTraffic();
      stopMemory();
      stopConnections();
    };
  }, [client]);

  const t = MESSAGES[locale];

  const inspected = useMemo(
    () => (configSnap ? inspectConfig(configSnap.content) : null),
    [configSnap],
  );

  if (!session || !client) {
    return (
      <I18nProvider locale={locale} setLocale={setLocale}>
        <LoginView
          theme={theme}
          onToggleTheme={toggleTheme}
          onConnected={(savedSession, initialFile, ver) => {
            setConfigSnap(initialFile);
            setVersion(ver);
            setSession(savedSession);
          }}
        />
      </I18nProvider>
    );
  }

  const navItems: Array<{ key: PageKey; label: string }> = [
    { key: 'overview', label: t.nav.overview },
    { key: 'inbounds', label: t.nav.inbounds },
    { key: 'users', label: t.nav.users },
    { key: 'traffic', label: t.nav.traffic },
    { key: 'connections', label: t.nav.connections },
    { key: 'logs', label: t.nav.logs },
    { key: 'config', label: t.nav.config },
  ];

  const isDemo = session.baseUrl === 'https://demo.invalid';
  const activeConns = connectionsSnap?.connections ?? [];

  return (
    <I18nProvider locale={locale} setLocale={setLocale}>
      <div className="app-shell">
        <aside className="sidebar">
          <div className="brand-row">
            <div className="brand-title">
              <img src="favicon.svg" alt="" className="brand-icon" />
              <span>{t.appTitle}</span>
            </div>
            {isDemo ? <span className="badge badge-warn">{t.demoBadge}</span> : null}
          </div>

          <nav className="nav-list" aria-label="Main navigation">
            {navItems.map((item) => (
              <button
                key={item.key}
                type="button"
                className="nav-btn"
                aria-current={activePage === item.key ? 'page' : undefined}
                onClick={() => setActivePage(item.key)}
              >
                <span>{item.label}</span>
              </button>
            ))}
          </nav>

          <div className="sidebar-footer">
            <div className="sidebar-endpoint mono" title={session.baseUrl}>
              {session.baseUrl}
            </div>
            {configSnap && !configSnap.writable ? (
              <span className="badge badge-warn">{t.header.readOnly}</span>
            ) : null}
            <div className="toolbar-row">
              <button type="button" className="btn btn-sm" onClick={() => void refreshSnapshots()}>
                {t.header.refresh}
              </button>
              <button type="button" className="btn btn-sm" onClick={toggleTheme}>
                {theme === 'dark' ? t.header.themeLight : t.header.themeDark}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}
              >
                {t.header.langSwitch}
              </button>
              <button type="button" className="btn btn-sm btn-danger" onClick={handleDisconnect}>
                {t.header.logout}
              </button>
            </div>
          </div>
        </aside>

        <div className="main-area">
          <header className="mobile-topbar">
            <div className="mobile-topbar-head">
              <div className="brand-title">
                <img src="favicon.svg" alt="" className="brand-icon" />
                <span>{t.appTitle}</span>
                {isDemo ? <span className="badge badge-warn">{t.demoBadge}</span> : null}
              </div>
              <div className="toolbar-row">
                <button type="button" className="btn btn-sm" onClick={toggleTheme}>
                  {theme === 'dark' ? t.header.themeLight : t.header.themeDark}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}
                >
                  {t.header.langSwitch}
                </button>
                <button type="button" className="btn btn-sm btn-danger" onClick={handleDisconnect}>
                  {t.header.logout}
                </button>
              </div>
            </div>
            <nav className="mobile-nav-scroll" aria-label="Mobile navigation">
              {navItems.map((item) => (
                <button
                  key={item.key}
                  type="button"
                  className="btn btn-sm"
                  aria-current={activePage === item.key ? 'page' : undefined}
                  style={
                    activePage === item.key
                      ? { borderColor: 'var(--accent)', fontWeight: 700 }
                      : undefined
                  }
                  onClick={() => setActivePage(item.key)}
                >
                  {item.label}
                </button>
              ))}
            </nav>
          </header>

          <main className="main-content">
            {bootError ? (
              <div className="alert-banner-wrap">
                <div className="notice notice-danger" role="alert">
                  {bootError}
                </div>
              </div>
            ) : null}

            {inspected?.parseError ? (
              <div className="alert-banner-wrap">
                <div className="notice notice-warn" role="alert">
                  {t.yamlParseError}: {inspected.parseError}
                </div>
              </div>
            ) : null}

            {activePage === 'overview' && (
              <OverviewPage
                version={version}
                stats={stats}
                traffic={traffic}
                memory={memory}
                warnings={warnings}
                activeConnectionsCount={activeConns.length}
                inboundsCount={inspected?.inbounds.length ?? 0}
                usersCount={inspected?.users.length ?? 0}
                revision={configSnap?.revision ?? ''}
                writable={configSnap?.writable ?? false}
              />
            )}

            {activePage === 'inbounds' && configSnap && inspected && (
              <InboundsPage
                rawYaml={configSnap.content}
                inbounds={inspected.inbounds}
                users={inspected.users}
                stats={stats}
                connections={connectionsSnap}
                writable={configSnap.writable}
                onStageYamlChange={(nextYaml) => setStagedYaml(nextYaml)}
                onOpenShare={(inboundName) => setShareTarget({ inboundName })}
              />
            )}

            {activePage === 'users' && configSnap && inspected && (
              <UsersPage
                rawYaml={configSnap.content}
                users={inspected.users}
                inbounds={inspected.inbounds}
                runtimeUsers={runtimeUsers}
                writable={configSnap.writable}
                onStageYamlChange={(nextYaml) => setStagedYaml(nextYaml)}
                onOpenShareForUser={(userName, inboundName) =>
                  setShareTarget({ userName, inboundName })
                }
              />
            )}

            {activePage === 'traffic' && (
              <TrafficPage
                client={client}
                statsHistoryEnabledInYaml={inspected?.statsHistoryEnabled ?? true}
              />
            )}

            {activePage === 'connections' && (
              <ConnectionsPage
                client={client}
                connections={activeConns}
                onRefreshConnections={refreshConnectionsOnce}
              />
            )}

            {activePage === 'logs' && <LogsPage client={client} />}

            {activePage === 'config' && configSnap && (
              <ConfigPage
                client={client}
                diskContent={configSnap.content}
                revision={configSnap.revision}
                writable={configSnap.writable}
                onReloadFromDisk={reloadConfigFromDisk}
                onStageYamlChange={(nextYaml) => setStagedYaml(nextYaml)}
              />
            )}
          </main>
        </div>
      </div>

      {stagedYaml !== null && configSnap ? (
        <DiffSaveModal
          client={client}
          baseContent={configSnap.content}
          nextContent={stagedYaml}
          revision={configSnap.revision}
          writable={configSnap.writable}
          onClose={() => setStagedYaml(null)}
          onReloadFromDisk={reloadConfigFromDisk}
          onSaved={(newContent, newRevision, applied) => {
            setConfigSnap({
              content: newContent,
              revision: newRevision,
              writable: configSnap.writable,
            });
            setStagedYaml(null);
            if (applied) {
              setTimeout(() => void refreshRuntimeOnly(), 350);
            }
          }}
        />
      ) : null}

      {shareTarget !== null && inspected ? (
        <ShareModal
          inbounds={inspected.inbounds}
          users={inspected.users}
          initialInboundName={shareTarget.inboundName}
          initialUserName={shareTarget.userName}
          onClose={() => setShareTarget(null)}
        />
      ) : null}
    </I18nProvider>
  );
}
