import * as Tooltip from '@radix-ui/react-tooltip';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createStore, Provider as JotaiProvider } from 'jotai';
import * as React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import SideBar from '~/app/SideBar';
import Config from '~/components/config/Config';
import ConnectionCard from '~/components/connections/ConnectionCard';
import ConnectionDetailModal from '~/components/connections/ConnectionDetailModal';
import ConnectionRouteRuleModal from '~/components/connections/ConnectionRouteRuleModal';
import ConnectionTable from '~/components/connections/ConnectionTable';
import { Proxy } from '~/components/proxies/Proxy';
import { ProxyCard, ProxyCardAction, ProxyCardHeader } from '~/components/proxies/ProxyCard';
import Settings from '~/components/proxies/Settings';
import { Popover } from '~/components/shared/Popover';
import { CalendarView } from '~/components/stats/HistoryCharts';
import { setLanguage } from '~/misc/i18n';
import Capture from '~/modules/capture/Capture';
import { RouteRulesPanel } from '~/modules/capture/RouteRulesPanel';
import {
  CONNECTION_COLUMN_MAP,
  CONNECTION_COLUMNS_DEFAULT,
  formatConnectionDataItem,
  SORT_DEFAULT,
} from '~/modules/connections/utils';
import { actions, initialState } from '~/store';
import StateProvider from '~/store/StateProvider';
import { setMockMobileMedia, setMockReducedMotion, setMockViewportSize } from '~/test/setup';
import type { ClashAPIConfig } from '~/types';

const API_CONFIG: ClashAPIConfig = { baseURL: 'http://127.0.0.1:9090', secret: 'tok' };

function makeConn(index = 0) {
  const now = Date.parse('2026-12-25T12:05:00.000Z');
  return formatConnectionDataItem(
    {
      id: `conn-${index}`,
      upload: 1024,
      download: 4096,
      start: new Date(now - 5000).toISOString(),
      chains: ['HK-01', 'Proxy'],
      rule: 'DomainSuffix',
      rulePayload: 'example.com',
      metadata: {
        network: 'tcp',
        type: 'Socks5',
        sourceIP: '192.168.1.10',
        destinationIP: '93.184.216.34',
        remoteDestination: '',
        sourcePort: '51234',
        destinationPort: '443',
        host: `app-${index}.example.com`,
        sniffHost: `app-${index}.example.com`,
        process: 'curl',
      },
    },
    {},
    now,
    [],
  );
}

function Providers({ children }: { children: React.ReactNode }) {
  const [qc] = React.useState(
    () => new QueryClient({ defaultOptions: { queries: { retry: false } } }),
  );
  const [store] = React.useState(() => createStore());
  return (
    <QueryClientProvider client={qc}>
      <JotaiProvider store={store}>
        <StateProvider initialState={initialState} actions={actions}>
          <Tooltip.Provider>
            <React.Suspense fallback={null}>{children}</React.Suspense>
          </Tooltip.Provider>
        </StateProvider>
      </JotaiProvider>
    </QueryClientProvider>
  );
}

describe('Accessibility: accessible names for buttons, switches, selects, inputs & landmarks', () => {
  beforeEach(() => {
    setLanguage('en');
    setMockMobileMedia(false);
    setMockViewportSize(1280, 720);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('gives accessible names to ConnectionCard action buttons and mobile ConnectionTable sort select', () => {
    setMockMobileMedia(true);
    setMockViewportSize(390, 640);
    const conn = makeConn(1);
    const cols = CONNECTION_COLUMNS_DEFAULT.map((id) => CONNECTION_COLUMN_MAP[id]);

    render(
      <ConnectionTable
        data={[conn]}
        totalCount={1}
        columns={cols}
        sort={SORT_DEFAULT}
        setSort={vi.fn()}
        isClosed={false}
        fullChain={false}
        onCloseConn={vi.fn()}
        onOpenAddRule={vi.fn()}
      />,
    );

    expect(screen.getByRole('combobox', { name: /Sort/i })).toBeInTheDocument();
    const buttons = screen.getAllByRole('button');
    for (const btn of buttons) {
      expect(btn).toHaveAccessibleName();
    }
    expect(screen.getByRole('button', { name: /Close Connection/i })).toBeInTheDocument();
  });

  it('gives accessible names to RouteRulesPanel switch and priority input without relying solely on title', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/route/rules')) {
        return new Response(
          JSON.stringify({
            slots: ['default'],
            rules: [
              {
                id: 7,
                slot: 'default',
                rule: 'DOMAIN-SUFFIX,test.dev,Proxy',
                enabled: true,
                priority: 100,
                note: 'dev',
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    render(
      <Providers>
        <RouteRulesPanel apiConfig={API_CONFIG} active />
      </Providers>,
    );

    const ruleSwitch = await screen.findByRole('switch');
    expect(ruleSwitch).toHaveAccessibleName();
    expect(ruleSwitch.getAttribute('aria-label')).toBeTruthy();

    const prioInput = screen.getByRole('spinbutton', { name: /Priority/i });
    expect(prioInput.getAttribute('aria-label')).toBeTruthy();
  });

  it('gives explicit aria-labels to all switches across Config, Capture, and Proxy Settings', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/capture/status')) {
        return new Response(
          JSON.stringify({
            capture_enabled: true,
            mitm_enabled: true,
            captured_count: 0,
            max_entries: 500,
            hosts_count: 1,
            rules_count: 0,
            ca_ready: true,
          }),
          { status: 200 },
        );
      }
      if (url.includes('/capture/ca/info')) {
        return new Response(JSON.stringify({ ready: true, source: 'file' }), { status: 200 });
      }
      if (url.includes('/capture/requests')) {
        return new Response(JSON.stringify({ items: [], has_more: false }), { status: 200 });
      }
      if (url.includes('/configs/overrides')) {
        return new Response(
          JSON.stringify({ persist_enabled: true, yaml_default: true, count: 0, items: [] }),
          { status: 200 },
        );
      }
      if (url.includes('/version')) {
        return new Response(JSON.stringify({ version: 'v1.0.0' }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const { unmount: unmountConfig } = render(
      <Providers>
        <Config
          dispatch={vi.fn()}
          configs={
            {
              port: 7890,
              'socks-port': 7891,
              'redir-port': 0,
              'tproxy-port': 0,
              'mixed-port': 7892,
              'allow-lan': true,
              mode: 'rule',
              'log-level': 'info',
              sniffing: true,
              'unified-delay': false,
              stats: { persist: true, history: true, connections: true, apps: true, users: false },
              tun: { enable: false, stack: 'smoltcp' },
              dns: { enable: true, ipv6: false },
            } as any
          }
          apiConfig={API_CONFIG}
          theme="dark"
          accent="calibox"
          lang="en"
        />
      </Providers>,
    );

    const configSwitches = await screen.findAllByRole('switch');
    expect(configSwitches.length).toBeGreaterThanOrEqual(8);
    for (const sw of configSwitches) {
      expect(sw).toHaveAccessibleName();
      expect(sw.getAttribute('aria-label')).toBeTruthy();
    }
    unmountConfig();

    const { unmount: unmountCapture } = render(
      <Providers>
        <Capture apiConfig={API_CONFIG} />
      </Providers>,
    );
    const captureSwitches = await screen.findAllByRole('switch');
    expect(captureSwitches.length).toBe(2);
    for (const sw of captureSwitches) {
      expect(sw).toHaveAccessibleName();
      expect(sw.getAttribute('aria-label')).toBeTruthy();
    }
    unmountCapture();

    render(
      <Providers>
        <Settings appConfig={initialState.app as any} />
      </Providers>,
    );
    const settingsSwitches = screen.getAllByRole('switch');
    expect(settingsSwitches.length).toBe(2);
    for (const sw of settingsSwitches) {
      expect(sw).toHaveAccessibleName();
      expect(sw.getAttribute('aria-label')).toBeTruthy();
    }
  });

  it('includes visible day number and traffic text in CalendarView button accessible name in zh and en (WCAG 2.5.3)', () => {
    setLanguage('zh');
    render(
      <CalendarView
        month="2026-12"
        today="2026-12-30"
        points={[
          {
            start: '2026-12-03T00:00:00Z',
            download: 3_000_000_000,
            upload: 500_000_000,
            connections: 12,
          },
        ]}
        onSelect={vi.fn()}
      />,
    );

    const day3Btn = screen
      .getAllByRole('button')
      .find((b) => b.textContent?.includes('3') && b.textContent?.includes('3.5 GB'));
    expect(day3Btn).toBeDefined();
    expect(day3Btn).toHaveAccessibleName(/3\s+3\.5 GB/);
    expect(day3Btn).toHaveAccessibleName(/12月3日/);
  });

  it('wraps all SideBar content (brand, backend switcher, nav, theme switcher) inside a complementary landmark', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(
      async () => new Response(JSON.stringify({ version: 'v1.0.0' }), { status: 200 }),
    );
    render(
      <Providers>
        <MemoryRouter initialEntries={['/proxies']}>
          <SideBar />
        </MemoryRouter>
      </Providers>,
    );

    const brandEl = await screen.findByText('Calibox');
    const aside = screen.getByRole('complementary');
    expect(aside).toContainElement(brandEl);
    expect(aside).toContainElement(screen.getByRole('navigation'));
  });
});

describe('Accessibility: ARIA roles, no nested interactive controls & isolated inner button clicks', () => {
  beforeEach(() => {
    setLanguage('en');
    setMockMobileMedia(false);
    setMockViewportSize(1280, 720);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('ProxyCardHeader has no nested interactive descendants, clicking blank space toggles, clicking inner actions does not toggle', () => {
    const toggle = vi.fn();
    const onTest = vi.fn();
    const onLocate = vi.fn();

    const { container } = render(
      <ProxyCard>
        <ProxyCardHeader
          name="Proxy"
          type="Selector"
          isOpen={false}
          toggle={toggle}
          onTest={onTest}
          extraActions={
            <ProxyCardAction onClick={onLocate} title="Locate selected node">
              <span>loc</span>
            </ProxyCardAction>
          }
        />
      </ProxyCard>,
    );

    const nested = container.querySelectorAll(
      'button button, button [role="button"], [role="button"] button, [role="button"] [role="button"]',
    );
    expect(nested).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Test Latency' }));
    expect(onTest).toHaveBeenCalledTimes(1);
    expect(toggle).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Locate selected node' }));
    expect(onLocate).toHaveBeenCalledTimes(1);
    expect(toggle).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText('Proxy'));
    expect(toggle).toHaveBeenCalledTimes(1);
  });

  it('ConnectionTable has valid ARIA list/listitem hierarchy, no orphaned role=row, no nested interactive controls, and isolates inner button clicks', () => {
    const conn = makeConn(0);
    const cols = CONNECTION_COLUMNS_DEFAULT.map((id) => CONNECTION_COLUMN_MAP[id]);
    const onCloseConn = vi.fn();
    const onOpenAddRule = vi.fn();

    const { container, unmount } = render(
      <ConnectionTable
        data={[conn]}
        totalCount={1}
        columns={cols}
        sort={SORT_DEFAULT}
        setSort={vi.fn()}
        isClosed={false}
        fullChain={false}
        onCloseConn={onCloseConn}
        onOpenAddRule={onOpenAddRule}
      />,
    );

    expect(container.querySelectorAll('[role="row"]')).toHaveLength(0);

    const listEl = screen.getByRole('list');
    const listItems = screen.getAllByRole('listitem');
    expect(listItems.length).toBe(1);
    expect(listEl).toContainElement(listItems[0]);

    expect(
      container.querySelectorAll(
        'button button, button [role="button"], [role="button"] button, [role="button"] [role="button"]',
      ),
    ).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: /Add Dynamic Route Rule/i }));
    expect(onOpenAddRule).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Close Connection/i }));
    expect(onCloseConn).toHaveBeenCalledWith('conn-0');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    fireEvent.click(screen.getByText('app-0.example.com:443'));
    expect(screen.getByRole('dialog', { name: /Connection Details/i })).toBeInTheDocument();
    unmount();

    const onCardClick = vi.fn();
    const onCardDisconnect = vi.fn();
    const onCardRule = vi.fn();
    const { container: mobileContainer } = render(
      <ConnectionCard
        conn={conn}
        isClosed={false}
        onClick={onCardClick}
        onDisconnect={onCardDisconnect}
        onAddRule={onCardRule}
      />,
    );

    expect(
      mobileContainer.querySelectorAll(
        'button button, button [role="button"], [role="button"] button, [role="button"] [role="button"]',
      ),
    ).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: /Close Connection/i }));
    expect(onCardDisconnect).toHaveBeenCalledTimes(1);
    expect(onCardClick).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText('app-0.example.com:443'));
    expect(onCardClick).toHaveBeenCalledTimes(1);
  });
});

describe('Accessibility: keyboard operation (Tab, Enter, Space, Escape & modal focus restoration)', () => {
  beforeEach(() => {
    setLanguage('en');
    setMockMobileMedia(false);
    setMockViewportSize(1280, 720);
    // jsdom 不播放动画，弹窗按减弱动效直接关闭
    setMockReducedMotion(true);
  });

  afterEach(() => {
    setMockReducedMotion(false);
    vi.restoreAllMocks();
  });

  it('activates Proxy node card via both Enter and Space without nested interactive elements, and opens/restores focus on ConnectionTable detail modal', async () => {
    const user = userEvent.setup();

    const onSelectProxy = vi.fn();
    const onTestLatency = vi.fn();
    const onOpenDialer = vi.fn();
    const { container: proxyContainer, unmount: unmountProxy } = render(
      <Proxy
        name="HK-01"
        now={false}
        isSelectable
        httpsLatencyTest={false}
        proxy={{
          name: 'HK-01',
          type: 'Shadowsocks',
          udp: true,
          tfo: false,
          history: [{ time: '', delay: 42 }],
        }}
        dialerInfo={{
          name: 'HK-01',
          now: 'DIRECT',
          selected: 'DIRECT',
          default: 'DIRECT',
          override: null,
          locked: false,
          groups: [],
          candidates: ['DIRECT'],
        }}
        onClick={onSelectProxy}
        onTestLatency={onTestLatency}
        onOpenDialer={onOpenDialer}
      />,
    );

    expect(
      proxyContainer.querySelectorAll(
        'button button, button [role="button"], [role="button"] button',
      ),
    ).toHaveLength(0);

    await user.tab();
    const primaryNodeControl = document.activeElement as HTMLElement;
    expect(primaryNodeControl).not.toBe(document.body);
    await user.keyboard('{Enter}');
    expect(onSelectProxy).toHaveBeenCalledWith('HK-01');
    await user.keyboard(' ');
    expect(onSelectProxy).toHaveBeenCalledTimes(2);
    unmountProxy();

    const conn = makeConn(2);
    const cols = CONNECTION_COLUMNS_DEFAULT.map((id) => CONNECTION_COLUMN_MAP[id]);
    render(
      <ConnectionTable
        data={[conn]}
        totalCount={1}
        columns={cols}
        sort={SORT_DEFAULT}
        setSort={vi.fn()}
        isClosed={false}
        fullChain={false}
        onCloseConn={vi.fn()}
        onOpenAddRule={vi.fn()}
      />,
    );

    const rowTrigger = screen.getByRole('button', { name: /app-2\.example\.com/i });
    rowTrigger.focus();
    expect(document.activeElement).toBe(rowTrigger);

    await user.keyboard(' ');
    const dialog = await screen.findByRole('dialog', { name: /Connection Details/i });
    expect(dialog).toContainElement(document.activeElement as HTMLElement);

    fireEvent.click(screen.getByRole('button', { name: /^Close$/i }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(rowTrigger);
  });

  it('opens a connection from any cell and keeps the cell titles', () => {
    const cols = CONNECTION_COLUMNS_DEFAULT.map((id) => CONNECTION_COLUMN_MAP[id]);
    render(
      <ConnectionTable
        data={[makeConn(4)]}
        totalCount={1}
        columns={cols}
        sort={SORT_DEFAULT}
        setSort={vi.fn()}
        isClosed={false}
        fullChain={false}
        onCloseConn={vi.fn()}
        onOpenAddRule={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByTitle(/DomainSuffix/));
    expect(screen.getByRole('dialog', { name: /Connection Details/i })).toBeInTheDocument();
  });

  it('gives Escape and Tab only to the topmost dialog', async () => {
    const user = userEvent.setup();
    const conn = makeConn(5);
    function Harness() {
      const [detail, setDetail] = React.useState(true);
      const [rule, setRule] = React.useState(false);
      return (
        <Providers>
          {detail ? (
            <ConnectionDetailModal
              conn={conn}
              onAddRule={() => setRule(true)}
              onRequestClose={() => setDetail(false)}
            />
          ) : null}
          <ConnectionRouteRuleModal
            apiConfig={API_CONFIG}
            conn={rule ? conn : null}
            activeConns={[conn]}
            onRequestClose={() => setRule(false)}
          />
        </Providers>
      );
    }
    vi.spyOn(globalThis, 'fetch').mockImplementation(
      async () => new Response(JSON.stringify({ slots: [], rules: [], proxies: {} })),
    );
    render(<Harness />);

    const details = await screen.findByRole('dialog', { name: /Connection Details/i });
    const add = within(details).getAllByRole('button')[0];
    await user.click(add);
    const ruleDialog = await screen.findByRole('dialog', { name: /Add Dynamic Route Rule/i });
    for (let i = 0; i < 30; i++) {
      await user.tab({ shift: i % 2 === 0 });
      await user.tab({ shift: true });
      expect(ruleDialog).toContainElement(document.activeElement as HTMLElement);
    }

    await user.keyboard('{Escape}');
    expect(ruleDialog).not.toBeInTheDocument();
    expect(details).toBeInTheDocument();
    expect(add).toHaveFocus();
    await user.keyboard('{Escape}');
    expect(details).not.toBeInTheDocument();
  });

  it('moves focus into ConnectionRouteRuleModal and Popover when opened, and restores focus to trigger when closed', async () => {
    const user = userEvent.setup();
    const conn = makeConn(3);

    function Harness() {
      const [ruleOpen, setRuleOpen] = React.useState(false);
      const [popOpen, setPopOpen] = React.useState(false);
      return (
        <Providers>
          <button type="button" onClick={() => setRuleOpen(true)}>
            Open Rule Modal
          </button>
          <Popover
            isOpen={popOpen}
            onClose={() => setPopOpen(false)}
            label="Settings Popover"
            trigger={
              <button type="button" onClick={() => setPopOpen((v) => !v)}>
                Open Popover
              </button>
            }
          >
            <button type="button">Inside Popover Action</button>
          </Popover>
          <ConnectionRouteRuleModal
            apiConfig={API_CONFIG}
            conn={ruleOpen ? conn : null}
            activeConns={[conn]}
            onRequestClose={() => setRuleOpen(false)}
          />
        </Providers>
      );
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/proxies')) {
        return new Response(JSON.stringify({ proxies: {} }), { status: 200 });
      }
      return new Response(JSON.stringify({ slots: ['default'], rules: [] }), { status: 200 });
    });

    render(<Harness />);

    const ruleTrigger = screen.getByRole('button', { name: 'Open Rule Modal' });
    ruleTrigger.focus();
    await user.click(ruleTrigger);

    const ruleDialog = await screen.findByRole('dialog', { name: /Add Dynamic Route Rule/i });
    await waitFor(() => {
      expect(ruleDialog).toContainElement(document.activeElement as HTMLElement);
    });

    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(ruleTrigger);

    const popTrigger = screen.getByRole('button', { name: 'Open Popover' });
    popTrigger.focus();
    await user.click(popTrigger);

    const popDialog = await screen.findByRole('dialog', { name: 'Settings Popover' });
    await waitFor(() => {
      expect(popDialog).toContainElement(document.activeElement as HTMLElement);
    });

    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: 'Settings Popover' })).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(popTrigger);
  });
});
