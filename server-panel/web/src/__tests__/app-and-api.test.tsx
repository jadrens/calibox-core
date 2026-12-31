import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { ServerApiClient } from '~/api/client';
import { App } from '~/App';
import {
  loadLocale,
  loadPublicHost,
  loadTheme,
  saveLocale,
  savePublicHost,
  saveTheme,
} from '~/auth/storage';
import { generateRealityKeyPair } from '~/crypto/keys';

describe('ServerApiClient, storage preferences, WebSocket streams, and App pages', () => {
  it('exercises all storage helpers and ServerApiClient REST + WebSocket methods', async () => {
    expect(loadPublicHost()).toBe('');
    expect(savePublicHost('  edge.example.com  ')).toBe('edge.example.com');
    expect(loadPublicHost()).toBe('edge.example.com');
    expect(savePublicHost('')).toBe('');

    saveLocale('zh');
    expect(loadLocale()).toBe('zh');
    saveLocale('en');
    expect(loadLocale()).toBe('en');

    saveTheme('dark');
    expect(loadTheme()).toBe('dark');
    saveTheme('light');
    expect(loadTheme()).toBe('light');

    const calls: Array<{ method: string; url: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        calls.push({ method, url });
        if (method === 'DELETE' || url.endsWith('/check')) {
          return new Response(null, { status: 204 });
        }
        if (url.endsWith('/warnings')) {
          return new Response(JSON.stringify({ warnings: [] }), { status: 200 });
        }
        if (url.endsWith('/users')) {
          return new Response(JSON.stringify({ users: {} }), { status: 200 });
        }
        if (url.includes('/stats/history')) {
          return new Response(
            JSON.stringify({
              enabled: true,
              persist: true,
              step: '1h',
              from: '2026-12-30T00:00:00Z',
              to: '2026-12-30T12:00:00Z',
              first: null,
              startedAt: '2026-12-30T00:00:00Z',
              upload: 0,
              download: 0,
              connections: 0,
              points: [],
              keys: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/stats')) {
          return new Response(
            JSON.stringify({
              startedAt: '2026-12-30T00:00:00Z',
              config: { persist: true, history: true, users: true, connections: true, apps: false },
              uploadTotal: 100,
              downloadTotal: 200,
              up: 10,
              down: 20,
              activeConnections: 0,
              closedConnections: 1,
              totalConnections: 1,
              inbounds: [],
              outbounds: [],
              users: [],
              domains: [],
            }),
            { status: 200 },
          );
        }
        if (url.endsWith('/connections')) {
          return new Response(
            JSON.stringify({ uploadTotal: 0, downloadTotal: 0, connections: [] }),
            { status: 200 },
          );
        }
        if (url.endsWith('/fail-text')) {
          return new Response('plain error text', { status: 500 });
        }
        return new Response(JSON.stringify({ revision: 'new-rev' }), { status: 200 });
      }),
    );

    const client = new ServerApiClient('https://edge.example.com:29090/');
    await client.getWarnings();
    await client.getUsers();
    await client.getStats('runtime');
    await client.resetStats();
    await client.getStatsHistory({ scope: 'all', step: '1h', by: 'users' });
    await client.clearStatsHistory();
    await client.getConnectionsSnapshot();
    await client.closeConnection('42');
    await client.closeAllConnections();
    await client.checkConfigFile('version: 2\n');
    const putRes = await client.putConfigFile({
      content: 'version: 2\n',
      revision: 'old',
      apply: false,
    });
    expect(putRes.revision).toBe('new-rev');
    expect(calls.length).toBe(11);

    // WebSocket subscription & message delivery + cleanup
    const received: Array<{ up: number; down: number }> = [];
    const states: boolean[] = [];
    let createdWsUrl = '';

    class FakeWs extends EventTarget {
      url: string;
      constructor(u: string) {
        super();
        this.url = u;
        createdWsUrl = u;
        setTimeout(() => {
          this.dispatchEvent(new Event('open'));
          this.dispatchEvent(
            new MessageEvent('message', { data: JSON.stringify({ up: 123, down: 456 }) }),
          );
        }, 5);
      }
      close() {
        this.dispatchEvent(new Event('close'));
      }
    }
    vi.stubGlobal('WebSocket', FakeWs);

    const stop = client.subscribeWebSocket<{ up: number; down: number }>(
      '/traffic',
      { interval: 1000 },
      (d) => received.push(d),
      (ok) => states.push(ok),
    );

    await waitFor(() => expect(received).toEqual([{ up: 123, down: 456 }]));
    expect(createdWsUrl).toBe('wss://edge.example.com:29090/core/traffic?interval=1000');
    expect(states).toContain(true);
    stop();
  });

  it('renders App across Overview, Inbounds, Users, Share modal, Traffic, Connections, Logs, and Configuration in English and Chinese', async () => {
    const kp = generateRealityKeyPair();
    const yaml = `version: 2
stats:
  history: true
api:
  enable: true
  listen: '127.0.0.1:29090'
  secret: 'app-token'
users:
  - name: alice
    traffic-limit: 100GiB
    uuid: '11111111-2222-4333-8444-555555555555'
    password: 'alice-password'
inbounds:
  - name: vless-reality
    type: vless
    listen: '0.0.0.0:443'
    users:
      - user: alice
    transport:
      type: reality
      config:
        private-key: '${kp.privateKey}'
        server-names: [cover.example.com]
        target: 'cover.example.com:443'
route:
  - 'MATCH,DIRECT'
`;

    savePublicHost('edge.example.com');

    class QuietWs extends EventTarget {
      close() {}
    }
    vi.stubGlobal('WebSocket', QuietWs);

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/status')) {
          return new Response(
            JSON.stringify({
              panel: '0.1.3',
              core: 'calibox-core 0.1.3',
              service: { state: 'active', enabled: true },
              error: null,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/logs')) {
          return new Response(JSON.stringify({ lines: [], cursor: null }), { status: 200 });
        }
        if (url.endsWith('/api/settings')) {
          return new Response(
            JSON.stringify({
              listen: '127.0.0.1:19191',
              tls: false,
              cert: null,
              key: null,
              core: '/usr/bin/calibox-core',
              config: '/etc/calibox/config.yaml',
              service: 'calibox-core.service',
            }),
            { status: 200 },
          );
        }
        if (url.endsWith('/api/config')) {
          return new Response(JSON.stringify({ content: yaml, revision: 'a'.repeat(64) }), {
            status: 200,
          });
        }
        if (url.endsWith('/warnings')) {
          return new Response(
            JSON.stringify({
              warnings: [
                {
                  code: 'priv.port.remap',
                  severity: 'warning',
                  feature: 'privileged-port',
                  target: 'inbound:vless-reality',
                  'required-caps': ['CAP_NET_BIND_SERVICE'],
                  action: 'remap',
                  message: 'remapped port',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.endsWith('/users')) {
          return new Response(
            JSON.stringify({
              users: {
                alice: {
                  name: 'alice',
                  id: null,
                  upload: 1024,
                  download: 2048,
                  limit: 107374182400,
                  remaining: 107374179328,
                  active: 1,
                },
              },
            }),
            { status: 200 },
          );
        }
        if (url.includes('/stats/history')) {
          return new Response(
            JSON.stringify({
              enabled: true,
              persist: true,
              step: '1h',
              from: '2026-12-30T00:00:00Z',
              to: '2026-12-30T12:00:00Z',
              first: '2026-12-30T00:00:00Z',
              startedAt: '2026-12-30T00:00:00Z',
              upload: 1024,
              download: 2048,
              connections: 3,
              points: [
                {
                  start: '2026-12-30T01:00:00Z',
                  upload: 1024,
                  download: 2048,
                  connections: 3,
                },
              ],
              keys: [{ key: 'alice', upload: 1024, download: 2048, connections: 3 }],
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            startedAt: '2026-12-30T00:00:00Z',
            config: { persist: true, history: true, users: true, connections: true, apps: false },
            uploadTotal: 1024,
            downloadTotal: 2048,
            up: 0,
            down: 0,
            activeConnections: 1,
            closedConnections: 2,
            totalConnections: 3,
            inbounds: [
              { key: 'vless-reality', upload: 1024, download: 2048, connections: 3, active: 1 },
            ],
            outbounds: [],
            users: [],
            domains: [],
          }),
          { status: 200 },
        );
      }),
    );

    render(<App />);
    expect(await screen.findByText('calibox-core 0.1.3')).toBeInTheDocument();
    expect(screen.getByText('priv.port.remap')).toBeInTheDocument();

    // Navigate to Inbounds and open Client Config share modal
    fireEvent.click(screen.getAllByRole('button', { name: 'Inbounds' })[0]);
    expect(await screen.findByText('vless-reality')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Client config' }));
    expect(await screen.findByRole('img', { name: 'Share URI QR code' })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });

    // Navigate to Users -> verify lifetime quota notice
    fireEvent.click(screen.getAllByRole('button', { name: 'Users' })[0]);
    expect(await screen.findByText(/lifetime cumulative limit/i)).toBeInTheDocument();

    // Navigate to Traffic, Connections, Logs, Configuration
    fireEvent.click(screen.getAllByRole('button', { name: 'Traffic' })[0]);
    expect(await screen.findByText('Traffic history')).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: 'Connections' })[0]);
    expect(await screen.findByText(/Live connections/)).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: 'Logs' })[0]);
    expect(await screen.findByRole('heading', { name: 'Logs' })).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: 'Configuration' })[0]);
    expect(await screen.findByText('Configuration file')).toBeInTheDocument();

    // Switch language to Chinese
    fireEvent.click(screen.getAllByRole('button', { name: '中文' })[0]);
    expect(await screen.findByText('配置文件编辑')).toBeInTheDocument();
  });
});
