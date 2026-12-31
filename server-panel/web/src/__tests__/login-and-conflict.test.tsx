import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { ServerApiClient } from '~/api/client';
import { App } from '~/App';
import { DiffSaveModal } from '~/components/DiffSaveModal';
import { ServicePanel } from '~/components/ServicePanel';
import { I18nProvider, MESSAGES } from '~/i18n/messages';
import { nextAddress } from '~/pages/SettingsPage';
import { enableApi } from '~/yaml/document';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe('Login, service control and saving', () => {
  it('signs in with a password, keeps no credential in the page, and signs out', async () => {
    let session = false;
    const urls: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      urls.push(String(input));
      expect(new Headers(init?.headers).get('X-Calibox-Panel')).toBe('1');
      if (path === '/api/login') {
        session = JSON.parse(String(init?.body)).password === 'good password';
        return session ? new Response(null, { status: 204 }) : json({ message: 'no' }, 401);
      }
      if (path === '/api/logout') {
        session = false;
        return new Response(null, { status: 204 });
      }
      if (!session) return json({ message: 'sign in first' }, 401);
      if (path === '/api/status') {
        return json({
          panel: '0.1.3',
          core: 'calibox-core 0.1.3',
          service: { state: 'failed', enabled: true },
          error: null,
        });
      }
      if (path === '/api/config') return json({ content: 'version: 2\n', revision: 'r' });
      return json({ message: 'the core does not answer' }, 502);
    });
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal(
      'WebSocket',
      class extends EventTarget {
        close() {}
      },
    );
    localStorage.setItem('calibox.server-panel.locale', 'en');
    const t = MESSAGES.en;

    render(<App />);
    fireEvent.change(await screen.findByLabelText(t.login.password), {
      target: { value: 'bad password' },
    });
    fireEvent.click(screen.getByRole('button', { name: t.login.submit }));
    expect(await screen.findByRole('alert')).toHaveTextContent(t.login.wrongPassword);

    fireEvent.change(screen.getByLabelText(t.login.password), {
      target: { value: 'good password' },
    });
    fireEvent.click(screen.getByRole('button', { name: t.login.submit }));
    // The panel works while the core is down.
    expect(await screen.findByText(t.service.states.failed)).toBeInTheDocument();
    expect(screen.getByText('calibox-core 0.1.3')).toBeInTheDocument();
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain('good password');
    expect(urls.join()).not.toContain('password');

    fireEvent.click(screen.getAllByRole('button', { name: t.header.logout })[0]);
    expect(await screen.findByLabelText(t.login.password)).toBeInTheDocument();
    expect(session).toBe(false);
  });

  it('asks before it interrupts the clients, and shows why the core did not start', async () => {
    const actions: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        actions.push(JSON.parse(String(init?.body)).action);
        return json({ message: 'systemctl restart: failed\nAddress in use' }, 500);
      }),
    );
    const t = MESSAGES.en;
    render(
      <I18nProvider locale="en" setLocale={() => {}}>
        <ServicePanel
          client={new ServerApiClient('https://edge.example.com')}
          status={{
            panel: '0.1.3',
            core: 'calibox-core 0.1.3',
            service: { state: 'active', enabled: true },
            error: null,
          }}
          onChanged={async () => {}}
        />
      </I18nProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: t.service.restart }));
    expect(screen.getByText(t.service.confirmRestart)).toBeInTheDocument();
    expect(actions).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: t.confirm.confirm }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Address in use');
    expect(actions).toEqual(['restart']);
  });

  it('finds the new address of the panel and turns on the API of the core', () => {
    const here = new URL('http://192.0.2.7:19191/') as unknown as Location;
    expect(nextAddress('https://0.0.0.0:8443/', here)).toBe('https://192.0.2.7:8443/');
    expect(nextAddress('https://[::]:8443/', here)).toBe('https://192.0.2.7:8443/');
    expect(nextAddress('http://127.0.0.1:1234/', here)).toBe('http://127.0.0.1:1234/');

    expect(enableApi('version: 2\n# note\nroute: []\n', 'new')).toBe(
      'version: 2\n# note\nroute: []\napi:\n  enable: true\n  secret: new\n',
    );
    expect(enableApi('api:\n  enable: false\n  secret: old\n', 'new')).toBe(
      'api:\n  enable: true\n  secret: old\n',
    );
  });

  it('previews diff, warns about client reconnects, handles 409 revision conflicts, and reloads from disk', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/config/check')) {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/api/config') && init?.method === 'PUT') {
        return new Response(
          JSON.stringify({ message: 'configuration file changed on disk; reload before saving' }),
          { status: 409 },
        );
      }
      return new Response('{}', { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const client = new ServerApiClient('https://edge.example.com:29090');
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
          onSaved={onSaved}
          onReloadFromDisk={onReload}
          onClose={onClose}
        />
      </I18nProvider>,
    );

    // Wait for /api/config/check validation to pass and verify reconnect warning is shown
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
