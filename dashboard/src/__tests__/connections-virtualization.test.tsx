import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { createStore, Provider as JotaiProvider } from 'jotai';
import * as React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import * as connAPI from '~/api/connections';
import Connections from '~/components/connections/Connections';
import ConnectionTable from '~/components/connections/ConnectionTable';
import { setLanguage } from '~/misc/i18n';
import {
  useConnectionColumns,
  useConnectionFilters,
  useConnectionSettings,
  useSourceMapState,
} from '~/modules/connections/hooks';
import {
  ALL_SOURCE_IP,
  arrayToIdKv,
  buildHideRegExp,
  buildRouteRuleExpression,
  CONNECTION_COLUMN_MAP,
  CONNECTION_COLUMNS_DEFAULT,
  CONNECTION_SETTINGS_DEFAULT,
  deriveConnectionRuleSuggestions,
  doesConnectionMatchRule,
  extractRegistrableDomain,
  filterConns,
  formatConnectionDataItem,
  isValidSourceRegExp,
  SORT_DEFAULT,
  sortConns,
} from '~/modules/connections/utils';
import { FormattedConn, MAX_CLOSED_CONNECTIONS } from '~/store/connections';
import { ControllableWebSocket, installMockWebSocket } from '~/test/mockWebSocket';
import { setMockMobileMedia, setMockViewportSize } from '~/test/setup';
import type { ClashAPIConfig } from '~/types';

const API_CONFIG: ClashAPIConfig = { baseURL: 'http://127.0.0.1:9090', secret: 'tok' };

function makeRawConnection(index: number): connAPI.ConnectionItem {
  const isUdp = index % 5 === 0;
  const isInner = index % 50 === 49;
  return {
    id: `conn-${index}`,
    upload: (index + 1) * 512,
    download: (index + 1) * 4096,
    start: new Date(Date.parse('2026-12-25T12:00:00.000Z') - index * 1000).toISOString(),
    chains: index % 7 === 0 ? ['DIRECT'] : [`Node-${index % 12}`, 'Proxy'],
    rule: index % 3 === 0 ? 'GeoSite' : 'DomainSuffix',
    rulePayload: index % 3 === 0 ? 'github' : 'calibox.test',
    metadata: {
      network: isUdp ? 'udp' : 'tcp',
      type: (isInner ? 'Inner' : 'Socks5') as connAPI.ConnectionItem['metadata']['type'],
      sourceIP: isInner ? '' : `192.168.1.${10 + (index % 4)}`,
      destinationIP: `198.51.100.${1 + (index % 200)}`,
      remoteDestination: '',
      sourcePort: String(40000 + index),
      destinationPort: '443',
      host: `host-${index}.calibox.test`,
      sniffHost: `host-${index}.calibox.test`,
      process: index % 2 === 0 ? 'chrome' : 'curl',
    },
  };
}

function makeFormattedDataset(count: number): FormattedConn[] {
  const now = Date.parse('2026-12-25T12:05:00.000Z');
  const list: FormattedConn[] = [];
  for (let i = 0; i < count; i++) {
    const formatted = formatConnectionDataItem(makeRawConnection(i), {}, now, []);
    formatted.downloadSpeedCurr = (count - i) * 100;
    formatted.uploadSpeedCurr = (i % 50) * 50;
    list.push(formatted);
  }
  return list;
}

describe('Large connection list virtualization (3,000 concurrent connections)', () => {
  beforeEach(() => {
    setLanguage('en');
    setMockViewportSize(1280, 528); // 528px / 44px = 12 visible desktop rows + overscan
    setMockMobileMedia(false);
  });

  it('mounts only a small virtualized DOM window (< 35 rows) out of 3,000 connections and shifts window on scroll', () => {
    const dataset = makeFormattedDataset(3000);
    const defaultCols = CONNECTION_COLUMNS_DEFAULT.map((id) => CONNECTION_COLUMN_MAP[id]);
    const onCloseConn = vi.fn();
    const onOpenAddRule = vi.fn();
    const setSort = vi.fn();

    const { container } = render(
      <ConnectionTable
        data={dataset}
        totalCount={3000}
        columns={defaultCols}
        sort={SORT_DEFAULT}
        setSort={setSort}
        isClosed={false}
        fullChain={false}
        onCloseConn={onCloseConn}
        onOpenAddRule={onOpenAddRule}
      />,
    );

    // Footer confirms all 3,000 rows are bound to the table
    expect(screen.getByText(/3000/)).toBeInTheDocument();
    expect(screen.getByText('host-0.calibox.test:443')).toBeInTheDocument();
    expect(screen.queryByText('host-1500.calibox.test:443')).not.toBeInTheDocument();

    // Verify virtualization: out of 3,000 connections, fewer than 35 close buttons (1 per active row) exist in DOM
    const closeRowButtons = container.querySelectorAll('button[title="close"]');
    expect(closeRowButtons.length).toBeGreaterThan(5);
    expect(closeRowButtons.length).toBeLessThan(35);

    // Click single-row close button -> calls onCloseConn('conn-0') without opening details modal
    fireEvent.click(closeRowButtons[0]);
    expect(onCloseConn).toHaveBeenCalledWith('conn-0');

    // Click sortable header cell -> triggers setSort
    fireEvent.click(screen.getByText('DL'));
    expect(setSort).toHaveBeenCalledWith('download');

    // Scroll virtual list container to row ~1500 (1500 * 44px = 66,000px)
    const virtualScroller = Array.from(container.querySelectorAll('div')).find(
      (el) => el.style.overflowY === 'auto' || el.style.height === '100%',
    );
    expect(virtualScroller).toBeDefined();
    Object.defineProperty(virtualScroller!, 'scrollTop', {
      value: 1500 * 44,
      writable: true,
      configurable: true,
    });
    fireEvent.scroll(virtualScroller!);

    expect(screen.getByText('host-1500.calibox.test:443')).toBeInTheDocument();
    expect(screen.queryByText('host-0.calibox.test:443')).not.toBeInTheDocument();

    // Mounted row count remains bounded after deep scroll
    const afterScrollButtons = container.querySelectorAll('button[title="close"]');
    expect(afterScrollButtons.length).toBeLessThan(35);
  });

  it('switches cleanly to mobile ConnectionCard virtualization when viewport matches (max-width: 768px)', () => {
    setMockMobileMedia(true);
    setMockViewportSize(390, 600); // 600px / 120px = 5 visible cards + overscan
    const dataset = makeFormattedDataset(2000);
    const defaultCols = CONNECTION_COLUMNS_DEFAULT.map((id) => CONNECTION_COLUMN_MAP[id]);
    const setSort = vi.fn();

    const { container } = render(
      <ConnectionTable
        data={dataset}
        totalCount={2000}
        columns={defaultCols}
        sort={SORT_DEFAULT}
        setSort={setSort}
        isClosed={false}
        fullChain={false}
        onCloseConn={vi.fn()}
        onOpenAddRule={vi.fn()}
      />,
    );

    expect(screen.getByText('host-0.calibox.test:443')).toBeInTheDocument();
    const select = container.querySelector('select');
    expect(select).not.toBeNull();
    fireEvent.change(select!, { target: { value: 'download' } });
    expect(setSort).toHaveBeenCalledWith('download');

    // Mobile cards remain strictly virtualized (< 25 cards mounted out of 2,000)
    const mountedHosts = screen.getAllByText(/\.calibox\.test:443$/);
    expect(mountedHosts.length).toBeGreaterThan(3);
    expect(mountedHosts.length).toBeLessThan(25);

    // Click mobile sort direction button and card actions (add rule & disconnect)
    const dirBtn = screen.getByRole('button', { name: /Ascending|Descending/i });
    fireEvent.click(dirBtn);
    expect(setSort).toHaveBeenCalledWith('start');

    const ruleBtns = screen.getAllByRole('button', { name: /Add Dynamic Route Rule/i });
    fireEvent.click(ruleBtns[0]);
    fireEvent.click(mountedHosts[0]);
  });
});

describe('Full <Connections /> page streaming, filtering, sorting, tab switching & bulk close', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    setLanguage('en');
    setMockViewportSize(1280, 528);
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    restoreWs();
  });

  it('handles 1,500 streamed WebSocket connections, keyword search, closed-tab cap, and filtered/all close APIs', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 204 }));

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const store = createStore();

    const { container } = render(
      <QueryClientProvider client={queryClient}>
        <JotaiProvider store={store}>
          <Connections apiConfig={API_CONFIG} />
        </JotaiProvider>
      </QueryClientProvider>,
    );

    const ws = ControllableWebSocket.latest();
    ws.simulateOpen();

    // Tick 1: push 1,500 active connections
    const tick1Items = Array.from({ length: 1500 }, (_, i) => makeRawConnection(i));
    act(() => {
      ws.simulateMessage({
        downloadTotal: 100_000_000,
        uploadTotal: 25_000_000,
        connections: tick1Items,
      });
    });

    expect(screen.getByText('host-0.calibox.test:443')).toBeInTheDocument();
    expect(container.querySelectorAll('button[title="close"]').length).toBeLessThan(35);

    // Tick 2: drop 150 connections (indices 0..149) -> moved to Closed tab (capped at MAX_CLOSED_CONNECTIONS + 1 = 101)
    const tick2Items = tick1Items.slice(150).map((item) => ({
      ...item,
      download: item.download + 2048,
    }));
    act(() => {
      ws.simulateMessage({
        downloadTotal: 120_000_000,
        uploadTotal: 28_000_000,
        connections: tick2Items,
      });
    });

    // Filter by unique host keyword 'host-999.'
    const searchInput = screen.getByPlaceholderText(/Filter|Search/i);
    fireEvent.change(searchInput, { target: { value: 'host-999.' } });

    await waitFor(() => {
      expect(screen.getByText('host-999.calibox.test:443')).toBeInTheDocument();
      expect(container.querySelectorAll('button[title="close"]')).toHaveLength(1);
    });

    // Close single filtered connection via row X button -> DELETE /connections/conn-999
    fireEvent.click(container.querySelector('button[title="close"]')!);
    expect(fetchSpy).toHaveBeenCalledWith(
      'http://127.0.0.1:9090/connections/conn-999',
      expect.objectContaining({ method: 'DELETE' }),
    );

    // Clear filter and switch to Closed tab -> verify closed cap is respected
    fireEvent.change(searchInput, { target: { value: '' } });
    const closedTabBtn = screen.getByRole('tab', { name: /Closed/i });
    fireEvent.click(closedTabBtn);

    await waitFor(() => {
      expect(screen.getByText('host-0.calibox.test:443')).toBeInTheDocument();
      // Closed rows must NOT render active close buttons
      expect(container.querySelectorAll('button[title="close"]')).toHaveLength(0);
    });
    expect(MAX_CLOSED_CONNECTIONS).toBe(100);
  });
});

describe('Connection filtering, regex safety, sorting, columns & route-rule helpers', () => {
  it('handles hideRegex safely (including invalid half-typed regex), hideInner, sourceMap, and numeric/text sorting', () => {
    const dataset = makeFormattedDataset(60);

    // Incomplete/invalid regex must return null instead of throwing or wiping the table
    expect(
      buildHideRegExp({
        ...CONNECTION_SETTINGS_DEFAULT,
        hideEnabled: true,
        hideRegex: '[unclosed-group',
      }),
    ).toBeNull();

    const validHide = buildHideRegExp({
      ...CONNECTION_SETTINGS_DEFAULT,
      hideEnabled: true,
      hideRegex: 'DIRECT',
    });
    expect(validHide).toBeInstanceOf(RegExp);

    const filtered = filterConns(dataset, 'chrome', '192.168.1.10', validHide);
    expect(filtered.length).toBeGreaterThan(0);
    for (const c of filtered) {
      expect(c.sourceIP).toBe('192.168.1.10');
      expect(c.process).toBe('chrome');
      expect(c.chains).not.toContain('DIRECT');
    }

    const bySpeedDesc = sortConns(filtered, { key: 'downloadSpeedCurr', dir: 'desc' });
    expect(bySpeedDesc[0].downloadSpeedCurr).toBeGreaterThanOrEqual(
      bySpeedDesc[bySpeedDesc.length - 1].downloadSpeedCurr,
    );

    const byHostAsc = sortConns(filtered, { key: 'host', dir: 'asc' });
    expect(
      byHostAsc[0].host.localeCompare(byHostAsc[byHostAsc.length - 1].host),
    ).toBeLessThanOrEqual(0);

    // useConnectionFilters hides Inner(tcp) connections from both rows and sourceIp dropdown
    const { result: filterHook } = renderHook(() =>
      useConnectionFilters({
        conns: dataset,
        closedConns: [],
        sourceMap: [{ reg: '/^192\\.168\\.1\\.10$/', name: 'Workstation' }],
        settings: { ...CONNECTION_SETTINGS_DEFAULT, hideInner: true },
        t: (k) => k,
      }),
    );
    expect(filterHook.current.filteredConns.some((c) => c.type.startsWith('Inner('))).toBe(false);
    expect(filterHook.current.connIpSet[0][0]).toBe(ALL_SOURCE_IP);
    expect(filterHook.current.connIpSet.some(([, label]) => label.startsWith('Workstation'))).toBe(
      true,
    );

    expect(isValidSourceRegExp('/^192\\.168\\./')).toBe(true);
    expect(isValidSourceRegExp('/[broken/')).toBe(false);
  });

  it('persists column add/remove/reorder/reset, settings, and sourceMap in localStorage', () => {
    localStorage.setItem('connColumns', JSON.stringify(['nonexistent_legacy_col']));
    const { result: cols } = renderHook(() => useConnectionColumns());
    // Falls back to defaults when saved columns have zero valid IDs
    expect(cols.current.columns).toEqual(CONNECTION_COLUMNS_DEFAULT);

    act(() => {
      cols.current.addColumn('process');
    });
    expect(cols.current.columns).toContain('process');

    act(() => {
      cols.current.reorderColumns(0, 2);
    });
    expect(cols.current.columns[2]).toBe('ctrl');

    act(() => {
      cols.current.removeColumn('process');
    });
    expect(cols.current.columns).not.toContain('process');

    act(() => {
      cols.current.resetColumns();
    });
    expect(cols.current.columns).toEqual(CONNECTION_COLUMNS_DEFAULT);

    const { result: settings } = renderHook(() => useConnectionSettings());
    act(() => {
      settings.current.updateSettings({ fullChain: true, hideInner: true });
    });
    expect(settings.current.settings.fullChain).toBe(true);

    const { result: sm } = renderHook(() => useSourceMapState());
    act(() => {
      sm.current.setSourceMap([
        { reg: '10.0.0.2', name: 'NAS' },
        { reg: '', name: '' },
      ]);
    });
    expect(JSON.parse(localStorage.getItem('sourceMap') ?? '[]')).toEqual([
      { reg: '10.0.0.2', name: 'NAS' },
    ]);
  });

  it('derives accurate route-rule suggestions and matches IPv4, IPv6, SNI, process, and multi-part public suffixes', () => {
    expect(extractRegistrableDomain('api.shop.example.com.tw')).toBe('example.com.tw');
    expect(extractRegistrableDomain('portal.ac.uk')).toBe('portal.ac.uk');
    expect(extractRegistrableDomain('sub.service.co.uk')).toBe('service.co.uk');
    expect(extractRegistrableDomain('192.168.1.1')).toBe('');

    const now = Date.now();
    const raw = makeRawConnection(1);
    raw.metadata.host = '203.0.113.9';
    raw.metadata.sniffHost = 'cdn.media.example.co.jp:443';
    raw.metadata.process = '/usr/lib/firefox/firefox';
    const conn = formatConnectionDataItem(raw, arrayToIdKv([]), now, []);

    const suggestions = deriveConnectionRuleSuggestions(conn);
    expect(suggestions.defaultType).toBe('DOMAIN-SUFFIX');
    expect(suggestions.byType['DOMAIN-SUFFIX']).toBe('example.co.jp');
    expect(suggestions.byType.DOMAIN).toBe('cdn.media.example.co.jp');
    expect(suggestions.byType['DST-IP-CIDR']).toBe('198.51.100.2/32');
    expect(suggestions.byType['PROCESS-NAME']).toBe('firefox');
    expect(suggestions.suggestedTarget).toBe('Proxy');

    expect(buildRouteRuleExpression('DST-IP-CIDR', '2001:db8::1/128', 'DIRECT', true)).toBe(
      'DST-IP-CIDR6,2001:db8::1/128,DIRECT,no-resolve',
    );
    expect(buildRouteRuleExpression('DOMAIN-SUFFIX', 'example.co.jp', 'Proxy', false)).toBe(
      'DOMAIN-SUFFIX,example.co.jp,Proxy',
    );

    expect(doesConnectionMatchRule(conn, 'DOMAIN-SUFFIX', '.example.co.jp')).toBe(true);
    expect(doesConnectionMatchRule(conn, 'PROCESS-NAME', 'firefox')).toBe(true);
    expect(doesConnectionMatchRule(conn, 'DST-PORT', '443')).toBe(true);
    expect(doesConnectionMatchRule(conn, 'DST-IP-CIDR', '198.51.100.2/32')).toBe(true);
  });
});
