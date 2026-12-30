import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { buildHttpUrl, buildWsUrl, ServerApiClient } from '~/api/client';
import { clearAuthSession, loadAuthSession, saveAuthSession } from '~/auth/storage';
import { DiffSaveModal } from '~/components/DiffSaveModal';
import { LoginView } from '~/components/LoginView';
import { I18nProvider, MESSAGES } from '~/i18n/messages';

describe('Login storage, URL credential rules, and 409 revision conflicts', () => {
  it('stores secret in sessionStorage by default, localStorage only when remembered, and never puts secret in HTTP URLs', () => {
    saveAuthSession({
      baseUrl: 'http://192.0.2.10:29090/',
      secret: 'ephemeral-token',
      remember: false,
    });
    expect(sessionStorage.getItem('calibox.server-dashboard.secret')).toBe('ephemeral-token');
    expect(localStorage.getItem('calibox.server-dashboard.secret')).toBeNull();
    expect(loadAuthSession()).toEqual({
      baseUrl: 'http://192.0.2.10:29090',
      secret: 'ephemeral-token',
      remember: false,
    });

    saveAuthSession({
      baseUrl: 'https://panel.example.com',
      secret: 'remembered-token',
      remember: true,
    });
    expect(sessionStorage.getItem('calibox.server-dashboard.secret')).toBeNull();
    expect(localStorage.getItem('calibox.server-dashboard.secret')).toBe('remembered-token');
    expect(loadAuthSession()?.remember).toBe(true);

    clearAuthSession();
    expect(loadAuthSession()).toBeNull();

    // HTTP URL builder forbids credentials in query parameters
    expect(() =>
      buildHttpUrl('https://panel.example.com', '/config/file', { token: 'leak' }),
    ).toThrow();
    expect(
      buildHttpUrl('https://panel.example.com', '/stats/history', {
        by: 'users',
        step: '1h',
      }),
    ).toBe('https://panel.example.com/stats/history?by=users&step=1h');

    // WebSocket URL builder converts scheme and attaches ?token=
    expect(buildWsUrl('https://panel.example.com', '/logs', 'ws-secret', { level: 'info' })).toBe(
      'wss://panel.example.com/logs?level=info&token=ws-secret',
    );
  });

  it('validates login against /version and /config/file, reporting 401 and 403 clearly without leaking secret in URLs', async () => {
    const requestedUrls: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      requestedUrls.push(url);
      const auth = new Headers(init?.headers).get('Authorization');
      if (auth === 'Bearer wrong-token') {
        return new Response(JSON.stringify({ message: 'Unauthorized' }), { status: 401 });
      }
      if (auth === 'Bearer valid-no-manage') {
        if (url.endsWith('/version')) {
          return new Response(JSON.stringify({ version: 'calibox-core 0.1.3' }), { status: 200 });
        }
        return new Response(
          JSON.stringify({ message: 'Configuration file management requires api.manage' }),
          { status: 403 },
        );
      }
      if (url.endsWith('/version')) {
        return new Response(JSON.stringify({ version: 'calibox-core 0.1.3' }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          content: 'version: 2\nroute: [MATCH,DIRECT]\n',
          revision: 'abc123rev',
          writable: true,
        }),
        { status: 200 },
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    const onConnected = vi.fn();
    render(
      <I18nProvider locale="en" setLocale={() => {}}>
        <LoginView theme="light" onToggleTheme={() => {}} onConnected={onConnected} />
      </I18nProvider>,
    );

    const addrInput = screen.getByLabelText(MESSAGES.en.login.baseUrlLabel);
    const secretInput = screen.getByLabelText(MESSAGES.en.login.secretLabel);
    fireEvent.change(addrInput, { target: { value: 'https://edge.example.com:29090' } });

    // 1. 401 Unauthorized
    fireEvent.change(secretInput, { target: { value: 'wrong-token' } });
    fireEvent.click(screen.getByRole('button', { name: MESSAGES.en.login.submit }));
    expect(await screen.findByRole('alert')).toHaveTextContent('401');

    // 2. 403 Forbidden (api.manage disabled)
    fireEvent.change(secretInput, { target: { value: 'valid-no-manage' } });
    fireEvent.click(screen.getByRole('button', { name: MESSAGES.en.login.submit }));
    expect(await screen.findByRole('alert')).toHaveTextContent('api.manage: true');

    // 3. Valid login without ticking Remember -> stored in sessionStorage
    fireEvent.change(secretInput, { target: { value: 'good-operator-token' } });
    fireEvent.click(screen.getByRole('button', { name: MESSAGES.en.login.submit }));
    await waitFor(() => expect(onConnected).toHaveBeenCalledTimes(1));
    expect(sessionStorage.getItem('calibox.server-dashboard.secret')).toBe('good-operator-token');
    expect(localStorage.getItem('calibox.server-dashboard.secret')).toBeNull();

    for (const u of requestedUrls) {
      expect(u).not.toContain('token');
      expect(u).not.toContain('good-operator-token');
    }
  });

  it('previews diff, warns about client reconnects, handles 409 revision conflicts, and reloads from disk', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/config/file/check')) {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/config/file') && init?.method === 'PUT') {
        return new Response(
          JSON.stringify({ message: 'configuration file changed on disk; reload before saving' }),
          { status: 409 },
        );
      }
      return new Response('{}', { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const client = new ServerApiClient('https://edge.example.com:29090', 'op-token');
    const onReload = vi.fn(async () => {});
    const onSaved = vi.fn();
    const onClose = vi.fn();

    render(
      <I18nProvider locale="en" setLocale={() => {}}>
        <DiffSaveModal
          client={client}
          baseContent={'version: 2\nroute:\n  - MATCH,DIRECT\n'}
          nextContent={'version: 2\n# added comment\nroute:\n  - MATCH,DIRECT\n'}
          revision="stale-rev"
          writable={true}
          onSaved={onSaved}
          onReloadFromDisk={onReload}
          onClose={onClose}
        />
      </I18nProvider>,
    );

    // Wait for /config/file/check validation to pass and verify reconnect warning is shown
    expect(await screen.findByText(MESSAGES.en.diffModal.checkValid)).toBeInTheDocument();
    expect(screen.getByText(MESSAGES.en.diffModal.reconnectWarning)).toBeInTheDocument();

    // Submit PUT -> gets 409 Conflict -> shows clear conflict alert & Reload action
    fireEvent.click(screen.getByRole('button', { name: MESSAGES.en.diffModal.confirmApply }));
    expect(await screen.findByText(MESSAGES.en.diffModal.conflictTitle)).toBeInTheDocument();
    expect(onSaved).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: MESSAGES.en.diffModal.reloadNow }));
    await waitFor(() => expect(onReload).toHaveBeenCalledTimes(1));
  });
});
