import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { ServerApiClient } from '~/api/client';
import { App } from '~/App';
import { saveLocale } from '~/auth/storage';
import { generateRealityKeyPair } from '~/crypto/keys';
import { I18nProvider } from '~/i18n/messages';
import { OverviewPage } from '~/pages/OverviewPage';
import { TrafficPage } from '~/pages/TrafficPage';

function installMockBackend() {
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

  class MockWs extends EventTarget {
    url: string;
    constructor(u: string) {
      super();
      this.url = u;
      setTimeout(() => {
        this.dispatchEvent(new Event('open'));
        if (this.url.includes('/connections')) {
          this.dispatchEvent(
            new MessageEvent('message', {
              data: JSON.stringify({
                uploadTotal: 1024,
                downloadTotal: 2048,
                connections: [
                  {
                    id: 'conn-1',
                    start: '2026-12-30T01:00:00Z',
                    metadata: {
                      network: 'tcp',
                      type: 'vless',
                      inboundName: 'vless-reality',
                      user: 'alice',
                      protocol: 'tls',
                      host: 'api.example.com',
                      destinationIP: '192.0.2.201',
                      destinationPort: '443',
                      sourceIP: '192.0.2.14',
                      sourcePort: '52410',
                    },
                    chains: ['DIRECT'],
                    rule: 'MATCH',
                    rulePayload: '',
                    upload: 512,
                    download: 1024,
                  },
                ],
              }),
            }),
          );
        }
      }, 0);
    }
    close() {}
  }

  vi.stubGlobal('WebSocket', MockWs);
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
        return new Response(JSON.stringify({ warnings: [] }), { status: 200 });
      }
      if (url.endsWith('/users')) {
        return new Response(
          JSON.stringify({
            users: {
              alice: {
                name: 'alice',
                id: '101',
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
}

describe('Mobile card tables and accessibility landmarks', () => {
  it('wraps every dashboard page inside a single main landmark', async () => {
    saveLocale('en');
    installMockBackend();

    render(<App />);
    expect(await screen.findByText('calibox-core 0.1.3')).toBeInTheDocument();

    const pages: Array<{ nav: string; heading: RegExp }> = [
      { nav: 'Overview', heading: /^Overview$/ },
      { nav: 'Inbounds', heading: /^Inbounds$/ },
      { nav: 'Users', heading: /^Users$/ },
      { nav: 'Traffic', heading: /^Traffic history$/ },
      { nav: 'Connections', heading: /^Live connections/ },
      { nav: 'Logs', heading: /^Logs$/ },
      { nav: 'Configuration', heading: /^Configuration file$/ },
      { nav: 'Panel', heading: /^Panel settings$/ },
    ];

    for (const page of pages) {
      fireEvent.click(screen.getAllByRole('button', { name: page.nav })[0]);
      const main = screen.getByRole('main');
      expect(
        await within(main).findByRole('heading', { level: 1, name: page.heading }),
      ).toBeInTheDocument();
    }
  });

  it('attaches localized data-label attributes and card classes to Inbounds, Users, and Connections rows in English and Chinese', async () => {
    saveLocale('en');
    installMockBackend();

    render(<App />);
    expect(await screen.findByText('calibox-core 0.1.3')).toBeInTheDocument();

    const getRowLabels = (table: HTMLElement) => {
      const row = table.querySelector('tbody tr') as HTMLElement;
      expect(row).not.toBeNull();
      const cells = [...row.querySelectorAll('td')];
      return {
        row,
        titleCell: row.querySelector('td.card-cell-title'),
        actionCell: row.querySelector('td.card-cell-actions'),
        labels: cells
          .map((td) => td.getAttribute('data-label'))
          .filter((v): v is string => Boolean(v)),
      };
    };

    // English: Inbounds
    fireEvent.click(screen.getAllByRole('button', { name: 'Inbounds' })[0]);
    expect(await screen.findByText('vless-reality')).toBeInTheDocument();
    const ibEn = getRowLabels(screen.getByRole('table'));
    expect(ibEn.titleCell).toHaveTextContent('vless-reality');
    expect(ibEn.actionCell).not.toBeNull();
    expect(ibEn.labels).toEqual(['Protocol', 'Listen', 'Users', 'Traffic (Up / Down)', 'Active']);

    // English: Users
    fireEvent.click(screen.getAllByRole('button', { name: 'Users' })[0]);
    expect(await screen.findByText('alice')).toBeInTheDocument();
    const usrEn = getRowLabels(screen.getByRole('table'));
    expect(usrEn.titleCell).toHaveTextContent('alice');
    expect(usrEn.actionCell).not.toBeNull();
    expect(usrEn.labels).toEqual([
      'Credentials',
      'Inbounds',
      'Used (Up / Down)',
      'Quota',
      'Remaining',
      'Active',
    ]);

    // English: Connections
    fireEvent.click(screen.getAllByRole('button', { name: 'Connections' })[0]);
    expect(await screen.findByText('api.example.com:443')).toBeInTheDocument();
    const connEn = getRowLabels(screen.getByRole('table'));
    expect(connEn.titleCell).toHaveTextContent('alice');
    expect(connEn.actionCell).not.toBeNull();
    expect(connEn.labels).toEqual([
      'User',
      'Inbound',
      'Network',
      'Source',
      'Target',
      'Up / Down',
      'Rule / Outbound',
    ]);

    // Switch to Chinese and verify labels update across all three tables
    fireEvent.click(screen.getAllByRole('button', { name: '中文' })[0]);
    const connZh = getRowLabels(screen.getByRole('table'));
    expect(connZh.labels).toEqual([
      '用户',
      '入站',
      '协议',
      '来源地址',
      '目标地址',
      '上行 / 下行',
      '规则 / 出站',
    ]);

    fireEvent.click(screen.getAllByRole('button', { name: '入站' })[0]);
    expect(await screen.findByText('vless-reality')).toBeInTheDocument();
    expect(getRowLabels(screen.getByRole('table')).labels).toEqual([
      '协议',
      '监听地址',
      '用户数',
      '累计流量（上行 / 下行）',
      '活跃',
    ]);

    fireEvent.click(screen.getAllByRole('button', { name: '用户' })[0]);
    expect(await screen.findByText('alice')).toBeInTheDocument();
    expect(getRowLabels(screen.getByRole('table')).labels).toEqual([
      '已设凭据',
      '所属入站',
      '已用流量（上行 / 下行）',
      '总配额',
      '剩余配额',
      '活跃会话',
    ]);
  });

  it('renders non-empty localized headers for every column in TrafficPage time-series table', async () => {
    installMockBackend();
    const client = new ServerApiClient('https://edge.example.com:29090');

    const { rerender } = render(
      <I18nProvider locale="en" setLocale={() => {}}>
        <TrafficPage client={client} statsHistoryEnabledInYaml={true} />
      </I18nProvider>,
    );

    expect(await screen.findByText('alice')).toBeInTheDocument();
    const enHeaders = screen.getAllByRole('columnheader').map((th) => th.textContent?.trim() ?? '');
    expect(enHeaders).toHaveLength(11);
    for (const text of enHeaders) {
      expect(text.length).toBeGreaterThan(0);
    }

    rerender(
      <I18nProvider locale="zh" setLocale={() => {}}>
        <TrafficPage client={client} statsHistoryEnabledInYaml={true} />
      </I18nProvider>,
    );
    const zhHeaders = screen.getAllByRole('columnheader').map((th) => th.textContent?.trim() ?? '');
    expect(zhHeaders).toHaveLength(11);
    for (const text of zhHeaders) {
      expect(text.length).toBeGreaterThan(0);
    }
    expect(zhHeaders[9]).not.toBe(enHeaders[9]);
  });

  it('attaches localized data-label attributes and card classes to OverviewPage warnings rows in English and Chinese', () => {
    const warnings = [
      {
        code: 'priv.port.remap',
        severity: 'warning',
        feature: 'privileged-port',
        target: 'inbound:vless-reality',
        'required-caps': ['CAP_NET_BIND_SERVICE'],
        action: 'remap',
        message: 'remapped port',
      },
    ];

    const { rerender } = render(
      <I18nProvider locale="en" setLocale={() => {}}>
        <OverviewPage
          version="calibox-core 0.1.3"
          stats={null}
          traffic={{ up: 0, down: 0 }}
          memory={{ inuse: 1024, oslimit: 0 }}
          warnings={warnings}
          activeConnectionsCount={1}
          inboundsCount={1}
          usersCount={1}
          revision={'a'.repeat(64)}
        />
      </I18nProvider>,
    );

    const enTable = screen.getByRole('table');
    expect(enTable).toHaveClass('data-table-cards');
    const enCells = [...enTable.querySelectorAll('tbody tr td')];
    expect(enCells[0]).toHaveClass('card-cell-title');
    expect(enCells.map((td) => td.getAttribute('data-label'))).toEqual([
      'Code',
      'Target',
      'Action',
      'Required capabilities',
      'Message',
    ]);

    rerender(
      <I18nProvider locale="zh" setLocale={() => {}}>
        <OverviewPage
          version="calibox-core 0.1.3"
          stats={null}
          traffic={{ up: 0, down: 0 }}
          memory={{ inuse: 1024, oslimit: 0 }}
          warnings={warnings}
          activeConnectionsCount={1}
          inboundsCount={1}
          usersCount={1}
          revision={'a'.repeat(64)}
        />
      </I18nProvider>,
    );

    const zhCells = [...screen.getByRole('table').querySelectorAll('tbody tr td')];
    expect(zhCells.map((td) => td.getAttribute('data-label'))).toEqual([
      '代码',
      '对象',
      '处理方式',
      '所需权限',
      '说明',
    ]);
  });
});
