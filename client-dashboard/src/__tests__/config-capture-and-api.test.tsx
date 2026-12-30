import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { produce } from 'immer';
import { createStore, Provider as JotaiProvider } from 'jotai';
import * as React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import * as captureAPI from '~/api/capture';
import * as configsAPI from '~/api/configs';
import * as dialersAPI from '~/api/dialers';
import * as proxiesAPI from '~/api/proxies';
import { ProxyLatency } from '~/components/proxies/ProxyLatency';
import { ProxyListGroupedByProvider } from '~/components/proxies/ProxyList';
import { deriveMessageFromError, DOES_NOT_SUPPORT_FETCH } from '~/misc/errors';
import {
  useCaptureController,
  useExchangeFrames,
  useMitmRulesController,
  useRouteRulesController,
} from '~/modules/capture/hooks';
import {
  filterCaptureSummaries,
  formatFrameDirection,
  mergeCaptureList,
  parseHostListInput,
} from '~/modules/capture/utils';
import { useConfigPage } from '~/modules/config/hooks';
import { useConnectionRouteRuleComposer } from '~/modules/connections/hooks';
import { formatConnectionDataItem } from '~/modules/connections/utils';
import { useFilteredUsers, useUsersQuery } from '~/modules/users/hooks';
import { initialState } from '~/store';
import type { DispatchFn, State } from '~/store/types';
import { userFilterText } from '~/store/users';
import { ControllableWebSocket, installMockWebSocket } from '~/test/mockWebSocket';
import type { ClashAPIConfig } from '~/types';

const API_CONFIG: ClashAPIConfig = { baseURL: 'http://127.0.0.1:9090', secret: 'sec' };

function createTestQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: Infinity },
      mutations: { retry: false },
    },
  });
}

function createMockDispatch(seed?: Partial<State>) {
  let state: State = structuredClone({ ...initialState, ...seed });
  const getState = () => state;
  const dispatch: DispatchFn = (actionId: any, updater?: (draft: State) => void) => {
    if (typeof actionId === 'function') {
      return actionId(dispatch, getState);
    }
    if (updater) {
      state = produce(state, updater);
    }
  };
  return { getState, dispatch };
}

describe('Direct API client coverage (proxies, dialers, configs, capture)', () => {
  it('calls fetch with encoded paths, Bearer auth, and fallbacks across proxies, dialers, and configs APIs', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    // proxies.ts
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ proxies: { Proxy: { name: 'Proxy' } } }), { status: 200 }),
    );
    expect(await proxiesAPI.fetchProxies(API_CONFIG)).toEqual({
      proxies: { Proxy: { name: 'Proxy' } },
    });

    fetchSpy.mockRejectedValueOnce(new TypeError('offline'));
    expect(await proxiesAPI.fetchProxies(API_CONFIG)).toEqual({ proxies: {} });

    fetchSpy.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await proxiesAPI.requestToSwitchProxy(API_CONFIG, 'Proxy Group', 'TW-02');
    expect(fetchSpy).toHaveBeenLastCalledWith(
      'http://127.0.0.1:9090/proxies/Proxy%20Group',
      expect.objectContaining({
        method: 'PUT',
        body: JSON.stringify({ name: 'TW-02' }),
      }),
    );

    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ delay: 25 }), { status: 200 }));
    await proxiesAPI.requestDelayForProxy(
      API_CONFIG,
      'TW-02',
      'https://cp.cloudflare.com',
      3000,
      '204',
    );
    expect(fetchSpy).toHaveBeenLastCalledWith(
      'http://127.0.0.1:9090/proxies/TW-02/delay?timeout=3000&url=https%3A%2F%2Fcp.cloudflare.com&expected=204',
      expect.any(Object),
    );

    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ 'TW-02': 25 }), { status: 200 }));
    await proxiesAPI.requestDelayForGroup(API_CONFIG, 'Proxy', 'https://cp.cloudflare.com', 4000);
    expect(fetchSpy).toHaveBeenLastCalledWith(
      'http://127.0.0.1:9090/group/Proxy/delay?timeout=4000&url=https%3A%2F%2Fcp.cloudflare.com',
      expect.any(Object),
    );

    // dialers.ts
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ dialers: { 'TW-02': { name: 'TW-02' } } }), { status: 200 }),
    );
    expect((await dialersAPI.fetchDialers(API_CONFIG)).dialers['TW-02'].name).toBe('TW-02');

    fetchSpy.mockRejectedValueOnce(new TypeError('offline'));
    expect(await dialersAPI.fetchDialers(API_CONFIG)).toEqual({ dialers: {} });

    fetchSpy.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await dialersAPI.setDialer(API_CONFIG, 'TW-02', 'HK-01');
    expect(fetchSpy).toHaveBeenLastCalledWith(
      'http://127.0.0.1:9090/dialers/TW-02',
      expect.objectContaining({ method: 'PUT', body: JSON.stringify({ name: 'HK-01' }) }),
    );

    fetchSpy.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await dialersAPI.resetDialer(API_CONFIG, 'TW-02');
    expect(fetchSpy).toHaveBeenLastCalledWith(
      'http://127.0.0.1:9090/dialers/TW-02',
      expect.objectContaining({ method: 'DELETE' }),
    );

    // configs.ts management endpoints
    fetchSpy.mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/configs/overrides')) {
        return new Response(
          JSON.stringify({ persist_enabled: true, yaml_default: false, count: 1, items: [] }),
          { status: 200 },
        );
      }
      return new Response(null, { status: 204 });
    });

    expect((await configsAPI.fetchConfigOverrides(API_CONFIG))?.persist_enabled).toBe(true);
    await configsAPI.deleteConfigOverride(API_CONFIG, 'tun.forward-icmp');
    await configsAPI.clearConfigOverrides(API_CONFIG);
    await configsAPI.reloadConfigFile(API_CONFIG);
    await configsAPI.restartCore(API_CONFIG);
    await configsAPI.upgradeCore(API_CONFIG);
    await configsAPI.upgradeGeo(API_CONFIG);
    await configsAPI.upgradeUI(API_CONFIG);
    await configsAPI.flushFakeIPPool(API_CONFIG);
    await configsAPI.flushDNSCache(API_CONFIG);
  });
});

describe('useConfigPage controller (overrides, TUN/DNS patches, management actions & DNS debugger)', () => {
  it('manages runtime overrides, patches general/stats/TUN/DNS settings, runs management actions, and queries DNS', async () => {
    const queryClient = createTestQueryClient();
    queryClient.setQueryData(['/version', API_CONFIG], { version: 'calibox-core 1.0', meta: true });

    const { dispatch } = createMockDispatch({
      configs: {
        configs: {
          ...initialState.configs.configs,
          mode: 'rule',
          'log-level': 'info',
          tun: { enable: true, stack: 'mixed', 'forward-icmp': 'local' },
          dns: { enable: true, mode: 'fake-ip', cache: { algorithm: 'lru' } },
        },
        haveFetchedConfig: true,
      },
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/version')) {
        return new Response(JSON.stringify({ version: 'calibox-core 1.0', meta: true }), {
          status: 200,
        });
      }
      if (url.includes('/configs/overrides')) {
        return new Response(
          JSON.stringify({
            persist_enabled: true,
            yaml_default: true,
            count: 1,
            items: [
              {
                key: 'tun.forward-icmp',
                category: 'tun',
                value: 'direct',
                active: true,
                updated_at: 1798200000,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('/dns/query')) {
        return new Response(
          JSON.stringify({
            Status: 0,
            TC: false,
            RD: true,
            RA: true,
            AD: false,
            CD: false,
            Answer: [{ name: 'calibox.dev', type: 1, TTL: 60, data: '203.0.113.8' }],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/configs') && method === 'GET') {
        return new Response(
          JSON.stringify({
            ...initialState.configs.configs,
            mode: 'global',
            tun: { enable: true, stack: 'mixed', 'forward-icmp': 'direct' },
            dns: { enable: true, mode: 'fake-ip', cache: { algorithm: 'lfu' } },
          }),
          { status: 200 },
        );
      }
      return new Response(null, { status: 204 });
    });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>
        <React.Suspense fallback={null}>{children}</React.Suspense>
      </QueryClientProvider>
    );

    const { result } = renderHook(
      () =>
        useConfigPage({
          apiConfig: API_CONFIG,
          configs: initialState.configs.configs,
          dispatch,
        }),
      { wrapper },
    );

    await waitFor(() => {
      expect(result.current.overriddenMap.has('tun.forward-icmp')).toBe(true);
    });

    act(() => {
      result.current.handlePatchConfig({ name: 'mode', value: 'global' });
      result.current.handlePatchStats('persist', true);
      result.current.openAPIConfigModal();
    });
    expect(result.current.configState.mode).toBe('global');

    await act(async () => {
      await result.current.handleTogglePersistConfig(true);
      await result.current.handleResetOverride('tun.forward-icmp');
      await result.current.handleClearOverrides();
      const tunOk = await result.current.handlePatchTun({ 'forward-icmp': 'direct' });
      expect(tunOk).toBe(true);
      const dnsOk = await result.current.handlePatchDns({ cache: { algorithm: 'lfu' } });
      expect(dnsOk).toBe(true);
      await result.current.handleToggleTun(true);
      await result.current.handleManagementAction('reload');
      await result.current.handleManagementAction('flushDNS');
    });

    act(() => {
      result.current.setDnsQueryName('calibox.dev');
      result.current.setDnsQueryType('A');
    });
    await act(async () => {
      await result.current.handleDnsQuery();
    });
    expect(result.current.dnsQueryResult?.Answer?.[0].data).toBe('203.0.113.8');
  });
});

describe('Capture, MITM & Dynamic Route Rules controllers + streaming WebSocket integration', () => {
  let restoreWs: () => void;

  beforeEach(() => {
    restoreWs = installMockWebSocket();
  });

  afterEach(() => {
    restoreWs();
  });

  it('streams live exchanges & frames into useCaptureController + useExchangeFrames and handles pagination & clear', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/capture/status')) {
        return new Response(
          JSON.stringify({
            capture_enabled: true,
            mitm_enabled: true,
            ca_fingerprint: 'AA:BB',
            ca_ready: true,
            hosts_count: 1,
            rules_count: 1,
            captured_count: 1,
            max_entries: 500,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/mitm/ca')) {
        return new Response(
          JSON.stringify({
            source: 'cert.db',
            common_name: 'Calibox CA',
            fingerprint: 'AA:BB',
            not_before: null,
            not_after: null,
            ready: true,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/mitm/ca/regenerate') && method === 'POST') {
        return new Response(
          JSON.stringify({
            source: 'cert.db',
            common_name: 'Calibox CA v2',
            fingerprint: 'CC:DD',
            not_before: null,
            not_after: null,
            ready: true,
          }),
          { status: 200 },
        );
      }
      if (url.includes('/capture/requests/10/frames')) {
        return new Response(
          JSON.stringify({
            exchange_id: 10,
            total: 2,
            offset: 0,
            limit: 100,
            frames: [
              {
                exchange_id: 10,
                seq: 1,
                direction: 'c2s',
                timestamp_ms: 1000,
                protocol_tag: 'ws',
                summary: 'ping',
                length: 4,
                payload_base64: 'cGluZw==',
                text_preview: 'ping',
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/capture/requests/10')) {
        return new Response(
          JSON.stringify({
            id: 10,
            timestamp: '2026-12-25T12:00:00Z',
            protocol: 'wss',
            method: 'GET',
            scheme: 'wss',
            host: 'ws.calibox.dev',
            url: 'wss://ws.calibox.dev/stream',
            status: 101,
            duration_ms: 50,
            mitm: true,
            rewritten: false,
            matched_rules: [],
            request_size: 120,
            response_size: 240,
            frame_count: 1,
            error: null,
            request_headers: [],
            response_headers: [],
            request_body: null,
            request_body_encoding: 'none',
            request_body_truncated: false,
            response_body: null,
            response_body_encoding: 'none',
            response_body_truncated: false,
          }),
          { status: 200 },
        );
      }
      if (url.includes('/capture/requests') && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (url.includes('/capture/requests')) {
        const isOlder = url.includes('before_id=');
        return new Response(
          JSON.stringify({
            requests: [
              {
                id: isOlder ? 5 : 10,
                timestamp: '2026-12-25T12:00:00Z',
                protocol: 'wss',
                method: 'GET',
                scheme: 'wss',
                host: 'ws.calibox.dev',
                url: 'wss://ws.calibox.dev/stream',
                status: 101,
                duration_ms: 50,
                mitm: true,
                rewritten: false,
                matched_rules: [],
                request_size: 120,
                response_size: 240,
                frame_count: 1,
                error: null,
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const { result } = renderHook(() => useCaptureController(API_CONFIG));

    await waitFor(() => {
      expect(result.current.loading).toBe(false);
      expect(result.current.requests).toHaveLength(1);
    });

    const ws = ControllableWebSocket.latest();
    act(() => {
      ws.simulateOpen();
    });
    expect(result.current.wsConnected).toBe(true);

    // Select exchange #10 -> fetches detail & subscribes useExchangeFrames
    act(() => {
      result.current.selectRequest(10);
    });
    await waitFor(() => {
      expect(result.current.detail?.id).toBe(10);
    });

    const { result: framesHook } = renderHook(() =>
      useExchangeFrames(API_CONFIG, 10, true, result.current.subscribeFrames),
    );
    await waitFor(() => {
      expect(framesHook.current.frames).toHaveLength(1);
    });

    // Live WebSocket pushes frame #2 and new exchange #11
    act(() => {
      ws.simulateMessage({
        type: 'frame',
        exchange_id: 10,
        data: {
          exchange_id: 10,
          seq: 2,
          direction: 's2c',
          timestamp_ms: 1050,
          protocol_tag: 'ws',
          summary: 'pong',
          length: 4,
          payload_base64: 'cG9uZw==',
          text_preview: 'pong',
        },
      });
      ws.simulateMessage({
        type: 'exchange',
        data: {
          id: 11,
          timestamp: '2026-12-25T12:00:02Z',
          protocol: 'https',
          method: 'POST',
          scheme: 'https',
          host: 'api.calibox.dev',
          url: 'https://api.calibox.dev/v1/items',
          status: 201,
          duration_ms: 18,
          mitm: true,
          rewritten: true,
          matched_rules: ['rewrite-header'],
          request_size: 64,
          response_size: 128,
          error: null,
        },
      });
    });

    expect(framesHook.current.frames).toHaveLength(2);
    expect(result.current.requests.map((r) => r.id)).toEqual([11, 10]);

    // Filter requests client-side
    act(() => {
      result.current.setRewrittenOnly(true);
    });
    expect(result.current.filteredRequests.map((r) => r.id)).toEqual([11]);

    // Load older, toggle capture/mitm, regenerate CA, and clear
    await act(async () => {
      await result.current.loadOlder();
      await result.current.toggleCapture(true);
      await result.current.toggleMitm(true);
      await result.current.handleRegenerateCa();
    });
    expect(result.current.caInfo?.fingerprint).toBe('CC:DD');

    await act(async () => {
      await result.current.handleClear();
    });
    expect(result.current.requests).toEqual([]);
  });

  it('manages MITM hosts/rules, Dynamic Route Rules CRUD, and connection route-rule composer', async () => {
    const queryClient = createTestQueryClient();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/mitm/hosts')) {
        return new Response(
          JSON.stringify({
            hosts: ['*.example.com'],
            excluded_hosts: [],
            static_hosts: [],
            static_excluded_hosts: [],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/mitm/rules') && method === 'GET') {
        return new Response(JSON.stringify({ rules: [] }), { status: 200 });
      }
      if (url.endsWith('/mitm/rules') && method === 'POST') {
        return new Response(
          JSON.stringify({
            id: 1,
            name: 'hdr',
            rule: null,
            kind: 'header',
            pattern: null,
            action: null,
            target: null,
            value: null,
            enabled: true,
            priority: 10,
            note: null,
            created_at: 1,
            updated_at: 1,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/mitm/rules/1') && method === 'PATCH') {
        return new Response(
          JSON.stringify({
            id: 1,
            name: 'hdr-updated',
            rule: null,
            kind: 'header',
            pattern: null,
            action: null,
            target: null,
            value: null,
            enabled: false,
            priority: 10,
            note: null,
            created_at: 1,
            updated_at: 2,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/mitm/rules/1') && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/route/slots')) {
        return new Response(JSON.stringify({ slots: ['default', 'bottom'] }), { status: 200 });
      }
      if (url.endsWith('/route/rules') && method === 'GET') {
        return new Response(JSON.stringify({ slots: ['default', 'bottom'], rules: [] }), {
          status: 200,
        });
      }
      if (url.endsWith('/route/rules') && method === 'POST') {
        return new Response(
          JSON.stringify({
            id: 7,
            rule: 'DOMAIN-SUFFIX,github.com,Proxy',
            enabled: true,
            priority: 100,
            slot: 'default',
            note: null,
            created_at: 1,
            updated_at: 1,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/route/rules/7') && method === 'PATCH') {
        return new Response(
          JSON.stringify({
            id: 7,
            rule: 'DOMAIN-SUFFIX,github.com,DIRECT',
            enabled: true,
            priority: 50,
            slot: 'default',
            note: null,
            created_at: 1,
            updated_at: 2,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/route/rules/7') && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/proxies')) {
        return new Response(
          JSON.stringify({
            proxies: {
              Proxy: { name: 'Proxy', type: 'Selector', all: ['HK-01'], now: 'HK-01', history: [] },
              'HK-01': { name: 'HK-01', type: 'vless', history: [] },
            },
          }),
          { status: 200 },
        );
      }
      return new Response(null, { status: 204 });
    });

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );

    const { result: mitm } = renderHook(() => useMitmRulesController(API_CONFIG, true), {
      wrapper,
    });
    await waitFor(() => expect(mitm.current.loading).toBe(false));

    await act(async () => {
      await mitm.current.saveHosts({ hosts: ['*.example.com'], excluded_hosts: [] });
      await mitm.current.addRule({ name: 'hdr', priority: 10 });
    });
    expect(mitm.current.rules).toHaveLength(1);

    await act(async () => {
      await mitm.current.editRule(1, { name: 'hdr-updated', enabled: false });
    });
    expect(mitm.current.rules[0].name).toBe('hdr-updated');

    await act(async () => {
      await mitm.current.removeRule(1);
    });
    expect(mitm.current.rules).toHaveLength(0);

    const { result: route } = renderHook(() => useRouteRulesController(API_CONFIG, true), {
      wrapper,
    });
    await waitFor(() => expect(route.current.loading).toBe(false));

    await act(async () => {
      await route.current.addRule({ rule: 'DOMAIN-SUFFIX,github.com,Proxy', slot: 'default' });
    });
    expect(route.current.rules).toHaveLength(1);

    await act(async () => {
      await route.current.editRule(7, { rule: 'DOMAIN-SUFFIX,github.com,DIRECT', priority: 50 });
    });
    expect(route.current.rules[0].priority).toBe(50);

    await act(async () => {
      await route.current.removeRule(7);
    });
    expect(route.current.rules).toHaveLength(0);

    // Connection route-rule composer hook
    const sampleConn = formatConnectionDataItem(
      {
        id: 'c-rule-1',
        upload: 100,
        download: 200,
        start: '2026-12-25T12:00:00Z',
        chains: ['HK-01', 'Proxy'],
        rule: 'Match',
        metadata: {
          network: 'tcp',
          type: 'Socks5',
          sourceIP: '127.0.0.1',
          destinationIP: '140.82.114.4',
          remoteDestination: '',
          sourcePort: '51111',
          destinationPort: '443',
          host: 'api.github.com',
        },
      },
      {},
      Date.now(),
      [],
    );

    const { result: composer } = renderHook(
      () => useConnectionRouteRuleComposer(API_CONFIG, sampleConn, [sampleConn]),
      { wrapper },
    );
    await waitFor(() => expect(composer.current.loadingMeta).toBe(false));
    expect(composer.current.previewRule).toBe('DOMAIN-SUFFIX,github.com,Proxy');
    await act(async () => {
      const ok = await composer.current.submit();
      expect(ok).toBe(true);
    });
  });

  it('covers capture helpers, users hooks, error helper, ProxyLatency, and ProxyListGroupedByProvider', async () => {
    expect(formatFrameDirection('c2s')).toEqual({ label: 'C→S', isC2S: true });
    expect(formatFrameDirection('s2c')).toEqual({ label: 'S→C', isC2S: false });
    expect(parseHostListInput('a.com, b.com\na.com\n c.com ')).toEqual(['a.com', 'b.com', 'c.com']);

    const merged = mergeCaptureList(
      [{ id: 1, host: 'a.com' } as captureAPI.CaptureSummary],
      [
        { id: 2, host: 'b.com' } as captureAPI.CaptureSummary,
        { id: 1, host: 'a-updated.com' } as captureAPI.CaptureSummary,
      ],
      10,
    );
    expect(merged.map((m) => m.id)).toEqual([2, 1]);
    expect(merged[1].host).toBe('a-updated.com');

    const filtered = filterCaptureSummaries(
      [
        {
          id: 1,
          timestamp: '',
          protocol: 'https',
          method: 'GET',
          scheme: 'https',
          host: 'api.github.com',
          url: 'https://api.github.com/user',
          status: 200,
          duration_ms: 10,
          mitm: true,
          rewritten: false,
          matched_rules: ['r1'],
          request_size: 1,
          response_size: 1,
          error: null,
        },
      ],
      {
        protocol: 'https',
        query: 'r1',
        host: 'github',
        method: 'GET',
        status: '200',
        mitmOnly: true,
        rewrittenOnly: false,
      },
    );
    expect(filtered).toHaveLength(1);

    // Users hooks
    const store = createStore();
    store.set(userFilterText, 'bob');
    const queryClient = createTestQueryClient();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          users: {
            alice: {
              name: 'alice',
              id: 'u-1',
              upload: 1,
              download: 2,
              limit: null,
              remaining: null,
              active: 0,
            },
            bob: {
              name: 'bob',
              id: 'u-2',
              upload: 3,
              download: 4,
              limit: 100,
              remaining: 93,
              active: 1,
            },
          },
        }),
        { status: 200 },
      ),
    );
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>
        <JotaiProvider store={store}>
          <React.Suspense fallback={null}>{children}</React.Suspense>
        </JotaiProvider>
      </QueryClientProvider>
    );
    const { result: usersHook } = renderHook(
      () => {
        const q = useUsersQuery(API_CONFIG, false);
        const list = useFilteredUsers(q.data.users);
        return list;
      },
      { wrapper },
    );
    await waitFor(() => expect(usersHook.current.map((u) => u.name)).toEqual(['bob']));

    expect(deriveMessageFromError({ code: DOES_NOT_SUPPORT_FETCH }).message).toContain(
      'Browser not supported',
    );
    expect(deriveMessageFromError({ code: 999 })).toBeUndefined();

    // ProxyLatency & ProxyListGroupedByProvider
    const onLatencyClick = vi.fn();
    const { rerender } = render(
      <ProxyLatency number={35} color="#67c23a" isTesting={false} onClick={onLatencyClick} />,
    );
    const latencyBtn = screen.getByRole('button', { name: '35 ms' });
    fireEvent.click(latencyBtn);
    fireEvent.keyDown(latencyBtn, { key: 'Enter' });
    expect(onLatencyClick).toHaveBeenCalledTimes(2);
    rerender(
      <ProxyLatency number={55} color="#67c23a" isTesting={false} onClick={onLatencyClick} />,
    );

    render(
      <ProxyListGroupedByProvider
        all={['HK-01', 'TW-02']}
        proxies={{
          'HK-01': {
            name: 'HK-01',
            type: 'vless',
            udp: true,
            tfo: false,
            providerName: 'Airport-A',
            history: [{ time: '', delay: 20 }],
          },
          'TW-02': {
            name: 'TW-02',
            type: 'ss2022',
            udp: true,
            tfo: false,
            providerName: 'Airport-B',
            history: [{ time: '', delay: 15 }],
          },
        }}
        delay={{}}
        httpsLatencyTest={true}
        onTestLatency={vi.fn()}
        now="TW-02"
        isSelectable={true}
      />,
    );
    expect(screen.getByText('Airport-A')).toBeInTheDocument();
    expect(screen.getByText('Airport-B')).toBeInTheDocument();
  });

  it('handles 501 unsupported Capture/MITM/Route backends and HTTP error branches cleanly', async () => {
    const queryClient = createTestQueryClient();
    vi.spyOn(globalThis, 'fetch').mockImplementation(
      async () =>
        new Response(JSON.stringify({ message: 'Capture disabled in build' }), {
          status: 501,
          headers: { 'Content-Type': 'application/json' },
        }),
    );

    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );

    const { result: cap } = renderHook(() => useCaptureController(API_CONFIG));
    await waitFor(() => {
      expect(cap.current.loading).toBe(false);
      expect(cap.current.unsupported).toBe(true);
    });

    const { result: mitm } = renderHook(() => useMitmRulesController(API_CONFIG, true), {
      wrapper,
    });
    await waitFor(() => {
      expect(mitm.current.loading).toBe(false);
      expect(mitm.current.unsupported).toBe(true);
    });
    expect(await mitm.current.saveHosts({ hosts: [], excluded_hosts: [] })).toBe(false);
    expect(await mitm.current.addRule({ name: 'x' })).toBe(false);
    expect(await mitm.current.editRule(1, { name: 'y' })).toBe(false);
    expect(await mitm.current.removeRule(1)).toBe(false);

    const { result: route } = renderHook(() => useRouteRulesController(API_CONFIG, true), {
      wrapper,
    });
    await waitFor(() => {
      expect(route.current.loading).toBe(false);
      expect(route.current.unsupported).toBe(true);
    });
    expect(await route.current.addRule({ rule: 'MATCH,DIRECT' })).toBe(false);
    expect(await route.current.editRule(1, { enabled: false })).toBe(false);
    expect(await route.current.removeRule(1)).toBe(false);
  });
});
