import { act, renderHook } from '@testing-library/react';
import { produce } from 'immer';
import { createStore, getDefaultStore, Provider as JotaiProvider } from 'jotai';
import * as React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  CaptureApiError,
  createMitmRule,
  createRouteRule,
  fetchCaptureRequests,
  fetchCaptureStatus,
  isCaptureUnsupportedError,
} from '~/api/capture';
import * as configsAPI from '~/api/configs';
import { fetchRules } from '~/api/rules';
import { fetchStats, resetStats } from '~/api/stats';
import { fetchUsers } from '~/api/users';
import { fetchVersion } from '~/api/version';
import { getResolvedLanguage, resolveLang, setLanguage, t } from '~/misc/i18n';
import prettyBytes from '~/misc/pretty-bytes';
import { getURLAndInit, readErrorMessage } from '~/misc/request-helper';
import { clearState, loadState, saveState } from '~/misc/storage';
import { debounce, pad0, throttle, trimTrailingSlash } from '~/misc/utils';
import { useBackendConfigForm } from '~/modules/backend/hooks';
import {
  buildAPIBaseURL,
  detectEmbeddedAPIBaseURL,
  formatBackendLabel,
  splitAPIBaseURL,
  splitPastedHost,
  testAPIConfig,
} from '~/modules/backend/utils';
import {
  buildHexDumpRows,
  capTextForRender,
  decodeBase64Capped,
  extractHostAndPath,
  formatBodyText,
  formatCaDate,
  formatFingerprint,
  getExchangeProtocol,
  getStatusCategory,
  hasRewriteDiff,
  isStreamingProtocol,
} from '~/modules/capture/utils';
import {
  formatDnsRcode,
  formatDnsType,
  formatOverrideCategory,
  formatOverrideKeyLabel,
  formatOverrideValue,
  getBackendContent,
  parseListInput,
} from '~/modules/config/utils';
import { useFilteredRules, useRuleTypes } from '~/modules/rules/hooks';
import {
  filterAndSortBuckets,
  formatBytes,
  formatPercent,
  getDefaultStatSortDir,
  isDimensionCollectorEnabled,
  splitBytes,
} from '~/modules/stats/utils';
import { initialState } from '~/store';
import {
  addClashAPIConfig,
  getClashAPIConfig,
  getClashAPIConfigs,
  getSelectedClashAPIConfigIndex,
  parseConfigQueryString,
  removeClashAPIConfig,
  switchAccent,
  switchLang,
  switchTheme,
  updateAppConfig,
  updateClashAPIConfig,
  updateCollapsibleIsOpenBulk,
} from '~/store/app';
import {
  fetchConfigs,
  updateConfigs,
  updateDnsConfig,
  updateStatsConfig,
  updateTunConfig,
  updateTunFields,
} from '~/store/configs';
import { ruleFilterText } from '~/store/rules';
import { toastsAtom } from '~/store/toast';
import type { DispatchFn, State } from '~/store/types';
import type { ClashAPIConfig } from '~/types';

const API_CONFIG: ClashAPIConfig = { baseURL: 'http://127.0.0.1:9090', secret: 'tok-core' };

function createMockStore(seed?: Partial<State>) {
  let state: State = structuredClone({
    ...initialState,
    ...seed,
  });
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

describe('Core /configs, tun.forward-icmp optimistic updates, error rollback & FD-swap polling', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    getDefaultStore().set(toastsAtom, []);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('opens apiConfig modal when initial fetchConfigs fails or times out, and stores config when ok', async () => {
    const store = createMockStore();

    vi.spyOn(configsAPI, 'fetchConfigs').mockResolvedValueOnce(
      new Response('Unauthorized', { status: 401, statusText: 'Unauthorized' }),
    );

    await store.dispatch(fetchConfigs(API_CONFIG));
    expect(store.getState().modals.apiConfig).toBe(true);
    expect(store.getState().configs.haveFetchedConfig).toBe(false);

    vi.spyOn(configsAPI, 'fetchConfigs').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          mode: 'rule',
          'log-level': 'info',
          tun: { enable: true, stack: 'mixed', 'forward-icmp': 'local' },
        }),
        { status: 200 },
      ),
    );

    await store.dispatch(fetchConfigs(API_CONFIG));
    expect(store.getState().configs.haveFetchedConfig).toBe(true);
    expect(store.getState().configs.configs.tun?.['forward-icmp']).toBe('local');
  });

  it('optimistically updates tun.forward-icmp & tun.enable, rolls back on PATCH failure, and polls settle on success', async () => {
    const store = createMockStore({
      configs: {
        configs: {
          ...initialState.configs.configs,
          tun: { enable: true, stack: 'mixed', 'forward-icmp': 'blackhole' },
        },
        haveFetchedConfig: true,
      },
    });

    // 1. Failure path: PATCH /configs returns 400 -> reverts tun.forward-icmp back to 'blackhole'
    vi.spyOn(configsAPI, 'updateConfigs').mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'invalid forward-icmp device' }), { status: 400 }),
    );

    const failResult = await store.dispatch(
      updateTunFields(API_CONFIG, { 'forward-icmp': 'nonexistent0' }),
    );
    expect(failResult.ok).toBe(false);
    expect(store.getState().configs.configs.tun?.['forward-icmp']).toBe('blackhole');

    // 2. Success path: PATCH /configs 204 -> transient restart failure -> settles on updated /configs
    vi.spyOn(configsAPI, 'updateConfigs').mockResolvedValueOnce(
      new Response(null, { status: 204 }),
    );
    const fetchSpy = vi
      .spyOn(configsAPI, 'fetchConfigs')
      .mockRejectedValueOnce(new TypeError('Failed to fetch during VPN FD swap'))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            ...store.getState().configs.configs,
            tun: { enable: true, stack: 'system', 'forward-icmp': 'direct' },
          }),
          { status: 200 },
        ),
      );

    const promise = store.dispatch(
      updateTunFields(API_CONFIG, { stack: 'system', 'forward-icmp': 'direct' }),
    );
    // Optimistic state is already visible immediately!
    expect(store.getState().configs.configs.tun?.['forward-icmp']).toBe('direct');

    await vi.advanceTimersByTimeAsync(1000);
    const okResult = await promise;
    expect(okResult.ok).toBe(true);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(store.getState().configs.configs.tun).toEqual({
      enable: true,
      stack: 'system',
      'forward-icmp': 'direct',
    });

    // updateTunConfig helper delegates to updateTunFields({ enable })
    vi.spyOn(configsAPI, 'updateConfigs').mockResolvedValueOnce(
      new Response(null, { status: 204 }),
    );
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          ...store.getState().configs.configs,
          tun: { enable: false, stack: 'system', 'forward-icmp': 'direct' },
        }),
        { status: 200 },
      ),
    );
    const togglePromise = store.dispatch(updateTunConfig(API_CONFIG, false));
    await vi.advanceTimersByTimeAsync(500);
    await togglePromise;
    expect(store.getState().configs.configs.tun?.enable).toBe(false);
  });

  it('merges nested DNS config patches & reverts on failure, and updates general/stats configs', async () => {
    const store = createMockStore({
      configs: {
        configs: {
          ...initialState.configs.configs,
          mode: 'rule',
          dns: {
            enable: true,
            mode: 'fake-ip',
            cache: { algorithm: 'lru' },
            'fake-ip': { mode: 'random' },
          },
        },
        haveFetchedConfig: true,
      },
    });

    // Failed DNS patch rolls back nested cache & fake-ip fields
    vi.spyOn(configsAPI, 'updateConfigs').mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'bad CIDR' }), { status: 422 }),
    );
    const dnsFail = await store.dispatch(
      updateDnsConfig(API_CONFIG, {
        cache: { algorithm: 'lfu' },
        'fake-ip': { mode: 'sequential' },
      }),
    );
    expect(dnsFail.ok).toBe(false);
    expect(store.getState().configs.configs.dns?.cache?.algorithm).toBe('lru');
    expect(store.getState().configs.configs.dns?.['fake-ip']?.mode).toBe('random');

    // Successful general mode & stats config updates
    vi.spyOn(configsAPI, 'updateConfigs').mockImplementation(
      async () => new Response(null, { status: 204 }),
    );
    vi.spyOn(configsAPI, 'fetchConfigs').mockImplementation(
      async () =>
        new Response(
          JSON.stringify({
            ...store.getState().configs.configs,
            mode: 'global',
            stats: { persist: true, users: false, connections: true, apps: true },
          }),
          { status: 200 },
        ),
    );

    await store.dispatch(updateConfigs(API_CONFIG, { mode: 'global' }));
    expect(store.getState().configs.configs.mode).toBe('global');

    await store.dispatch(updateStatsConfig(API_CONFIG, { persist: true }));
    expect(store.getState().configs.configs.stats?.persist).toBe(true);
  });

  it('formats config override labels, DNS records, and config API endpoints cleanly', async () => {
    setLanguage('en');
    expect(parseListInput('1.1.1.1, 8.8.8.8\n223.5.5.5')).toEqual([
      '1.1.1.1',
      '8.8.8.8',
      '223.5.5.5',
    ]);
    expect(formatDnsRcode(0)).toBe('NOERROR');
    expect(formatDnsRcode(3)).toBe('NXDOMAIN');
    expect(formatDnsRcode(99)).toBe('RCODE(99)');
    expect(formatDnsType(1)).toBe('A');
    expect(formatDnsType(28)).toBe('AAAA');
    expect(formatDnsType(65)).toBe('HTTPS');
    expect(formatDnsType(999)).toBe('TYPE999');
    expect(getBackendContent({ version: 'calibox-core v1.0' })).toBe('calibox-core · ');
    expect(getBackendContent({ version: 'mihomo' })).toBe('');

    expect(formatOverrideKeyLabel('tun.forward-icmp')).toBeTruthy();
    expect(formatOverrideKeyLabel('dns.ipv6')).toBe('DNS IPv6');
    expect(formatOverrideKeyLabel('custom.key')).toBe('custom.key');
    expect(formatOverrideCategory('tun')).toBeTruthy();
    expect(formatOverrideCategory('other')).toBe('OTHER');
    expect(formatOverrideValue(undefined)).toBe('—');
    expect(formatOverrideValue(true)).toBe(t('on'));
    expect(formatOverrideValue(['1.1.1.1', '8.8.8.8'])).toBe('1.1.1.1, 8.8.8.8');
    expect(formatOverrideValue([])).toBe('[]');

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(JSON.stringify({ Status: 0 }), { status: 200 }));
    await configsAPI.queryDNS(API_CONFIG, ' example.com ', 'AAAA');
    expect(fetchSpy).toHaveBeenCalledWith(
      'http://127.0.0.1:9090/dns/query?name=example.com&type=AAAA',
      expect.any(Object),
    );
  });
});

describe('Backend URL management, store/app actions, i18n & storage persistence', () => {
  it('splits, validates, and builds IPv4/IPv6/HTTPS backend URLs and probes /version', async () => {
    expect(formatBackendLabel('https://proxy.example.com:9443')).toBe('proxy.example.com:9443');
    expect(splitAPIBaseURL('https://[2001:db8::1]:9443')).toEqual({
      protocol: 'https',
      host: '2001:db8::1',
      port: '9443',
    });
    expect(splitAPIBaseURL('ftp://bad.host')).toBeNull();

    expect(splitPastedHost('https://node.example.com:8443')).toEqual({
      protocol: 'https',
      host: 'node.example.com',
      port: '8443',
    });
    expect(splitPastedHost('10.0.0.1:9090')).toEqual({ host: '10.0.0.1', port: '9090' });
    expect(splitPastedHost('plain-hostname')).toBeNull();

    expect(buildAPIBaseURL({ protocol: 'http', host: '2001:db8::2', port: '9090' })).toEqual({
      baseURL: 'http://[2001:db8::2]:9090',
    });
    expect(buildAPIBaseURL({ protocol: 'http', host: '', port: '9090' })).toEqual({
      error: 'Host is required',
    });
    expect(buildAPIBaseURL({ protocol: 'http', host: '127.0.0.1', port: '70000' })).toEqual({
      error: 'Port must be a number between 1 and 65535',
    });

    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ version: 'calibox-core 1.2.0' }), { status: 200 }),
    );
    expect(await testAPIConfig(API_CONFIG)).toEqual({ ok: true, version: 'calibox-core 1.2.0' });

    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Invalid secret' }), { status: 401 }),
    );
    expect(await testAPIConfig(API_CONFIG)).toEqual({
      ok: false,
      reason: 'http',
      message: 'Invalid secret',
    });

    fetchSpy.mockResolvedValueOnce(new Response('<html>nginx</html>', { status: 200 }));
    expect(await testAPIConfig(API_CONFIG)).toEqual({ ok: false, reason: 'not_clash' });

    fetchSpy.mockRejectedValueOnce(new TypeError('Network unreachable'));
    expect(await testAPIConfig(API_CONFIG)).toEqual({ ok: false, reason: 'unreachable' });

    fetchSpy.mockResolvedValueOnce(new Response(null, { status: 401 }));
    expect(await detectEmbeddedAPIBaseURL()).toBe(window.location.origin);
  });

  it('manages saved backends with selected-index shift & duplicate merge, plus useBackendConfigForm', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('', { status: 404 }));
    const store = createMockStore();

    const cfg1 = { baseURL: 'http://10.0.0.1:9090', secret: 's1' };
    const cfg2 = { baseURL: 'http://10.0.0.2:9090', secret: 's2' };
    await store.dispatch(addClashAPIConfig(cfg1));
    await store.dispatch(addClashAPIConfig(cfg2));
    // Duplicate add is a no-op
    await store.dispatch(addClashAPIConfig(cfg1));
    expect(getClashAPIConfigs(store.getState())).toHaveLength(3);

    // Select index 2 (cfg2), then delete index 0 -> selected index shifts down to 1 (still cfg2!)
    store.dispatch('select2', (s) => {
      s.app.selectedClashAPIConfigIndex = 2;
    });
    const firstCfg = getClashAPIConfigs(store.getState())[0];
    await store.dispatch(removeClashAPIConfig(firstCfg));
    expect(getSelectedClashAPIConfigIndex(store.getState())).toBe(1);
    expect(getClashAPIConfig(store.getState()).baseURL).toBe('http://10.0.0.2:9090');

    // Updating cfg1 into cfg2 deduplicates and preserves selection
    await store.dispatch(updateClashAPIConfig(cfg1, cfg2));
    expect(getClashAPIConfigs(store.getState())).toHaveLength(1);
    expect(getClashAPIConfig(store.getState()).baseURL).toBe('http://10.0.0.2:9090');

    // Theme, accent, language & storage round-trip
    store.dispatch(switchTheme('dark'));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    store.dispatch(switchAccent('blue'));
    expect(document.documentElement.getAttribute('data-accent')).toBe('blue');
    store.dispatch(switchLang('zh'));
    expect(getResolvedLanguage()).toBe('zh');
    expect(resolveLang('en')).toBe('en');
    setLanguage('en');

    store.dispatch(updateAppConfig('proxySortBy', 'NameAsc'));
    store.dispatch(updateCollapsibleIsOpenBulk(['proxyGroup:Proxy', 'proxyGroup:Auto'], true));
    expect(store.getState().app.collapsibleIsOpen['proxyGroup:Proxy']).toBe(true);

    saveState(store.getState().app);
    expect(loadState()?.proxySortBy).toBe('NameAsc');
    clearState();
    expect(loadState()).toBeUndefined();

    expect(parseConfigQueryString('?hostname=10.0.0.5&port=9090&secret=abc')).toEqual({
      hostname: '10.0.0.5',
      port: '9090',
      secret: 'abc',
    });

    // Form hook paste & submit
    const onAddConfig = vi.fn();
    const onUpdateConfig = vi.fn();
    const { result: form } = renderHook(() =>
      useBackendConfigForm({ onAddConfig, onUpdateConfig }),
    );
    act(() => {
      form.current.handleInputOnChange({
        target: { name: 'host', value: 'https://edge.calibox.dev:8443' },
      } as React.ChangeEvent<HTMLInputElement>);
      form.current.handleInputOnChange({
        target: { name: 'secret', value: 'top-secret' },
      } as React.ChangeEvent<HTMLInputElement>);
    });
    expect(form.current.baseURLPreview).toBe('https://edge.calibox.dev:8443');
    act(() => {
      form.current.onConfirm();
    });
    expect(onAddConfig).toHaveBeenCalledWith({
      baseURL: 'https://edge.calibox.dev:8443',
      secret: 'top-secret',
    });
  });
});

describe('Stats, Capture, Rules, Users, Version APIs & formatting utilities', () => {
  it('normalizes /stats responses, handles 404/501 unsupported backends, and filters/sorts stat buckets', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    fetchSpy.mockResolvedValueOnce(new Response(null, { status: 404 }));
    expect(await fetchStats(API_CONFIG, 'all')).toEqual({ supported: false, data: null });

    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          config: { persist: true, users: false, connections: true, apps: true },
          uploadTotal: 10_000,
          downloadTotal: 90_000,
          up: -50,
          down: Number.NaN,
          activeConnections: 4,
          closedConnections: 12,
          totalConnections: 16,
          outbounds: [
            { key: 'TW-02', upload: 6000, download: 74_000, connections: 10, active: 3 },
            { key: 'HK-01', upload: 4000, download: 16_000, connections: 6, active: 1 },
            { key: '', upload: 999, download: 999 },
          ],
          apps: [
            { key: 'chrome', process: '/usr/bin/chrome', uid: 1000, upload: 1000, download: 9000 },
          ],
        }),
        { status: 200 },
      ),
    );

    const res = await fetchStats(API_CONFIG, 'all');
    expect(res.supported).toBe(true);
    if (res.supported) {
      expect(res.data.up).toBe(0);
      expect(res.data.down).toBe(0);
      expect(res.data.outbounds).toHaveLength(2);

      const summary = filterAndSortBuckets(res.data.outbounds, '', { key: 'total', dir: 'desc' });
      expect(summary.dimensionTotal).toBe(100_000);
      expect(summary.rows[0].key).toBe('TW-02');
      expect(summary.rows[0].share).toBeCloseTo(0.8);

      const uidFiltered = filterAndSortBuckets(res.data.apps, 'uid:1000', {
        key: 'key',
        dir: 'asc',
      });
      expect(uidFiltered.rows).toHaveLength(1);
    }

    fetchSpy.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(resetStats(API_CONFIG)).resolves.toBeUndefined();

    expect(getDefaultStatSortDir('key')).toBe('asc');
    expect(getDefaultStatSortDir('total')).toBe('desc');
    expect(
      isDimensionCollectorEnabled('apps', {
        persist: true,
        history: true,
        apps: false,
        users: true,
        connections: true,
      }),
    ).toBe(false);
    expect(formatBytes(1_500_000)).toBe('1.5 MB');
    expect(splitBytes(2048)).toEqual(['2.05', 'KB']);
    expect(formatPercent(0)).toBe('0%');
    expect(formatPercent(0.0004)).toBe('<0.1%');
    expect(formatPercent(0.425)).toBe('42.5%');
  });

  it('covers Capture REST & binary hex dump utilities, Rules/Users/Version APIs, and misc helpers', async () => {
    expect(prettyBytes(512)).toBe('512 B');
    expect(prettyBytes(1_234_567)).toBe('1.23 MB');
    expect(trimTrailingSlash('http://127.0.0.1:9090/')).toBe('http://127.0.0.1:9090');
    expect(pad0(7, 3)).toBe('007');
    expect(getURLAndInit(API_CONFIG).init.headers.Authorization).toBe('Bearer tok-core');
    expect(
      await readErrorMessage(new Response(JSON.stringify({ message: 'boom' }), { status: 500 })),
    ).toBe('boom');
    expect(await readErrorMessage(new Response('plain text', { status: 502 }))).toBe('502');

    vi.useFakeTimers();
    const fnT = vi.fn();
    const throttled = throttle(fnT, 100);
    throttled(1);
    throttled(2);
    expect(fnT).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(100);
    throttled(3);
    expect(fnT).toHaveBeenCalledTimes(2);

    const fnD = vi.fn();
    const debounced = debounce(fnD, 100);
    debounced('a');
    debounced('b');
    vi.advanceTimersByTime(100);
    expect(fnD).toHaveBeenCalledTimes(1);
    expect(fnD).toHaveBeenCalledWith('b');
    vi.useRealTimers();

    // Capture utilities
    expect(getExchangeProtocol({ protocol: 'WSS', scheme: 'https' })).toBe('wss');
    expect(isStreamingProtocol('wss')).toBe(true);
    expect(isStreamingProtocol('https')).toBe(false);
    expect(getStatusCategory(204, null)).toBe('2xx');
    expect(getStatusCategory(502, null)).toBe('5xx');
    expect(getStatusCategory(200, 'reset')).toBe('err');
    expect(
      extractHostAndPath({
        id: 1,
        timestamp: '',
        method: 'GET',
        scheme: 'https',
        host: '',
        url: 'https://api.calibox.dev/v1/ping?x=1',
        status: 200,
        duration_ms: 12,
        mitm: true,
        rewritten: false,
        matched_rules: [],
        request_size: 0,
        response_size: 0,
        error: null,
      }),
    ).toEqual({ host: 'api.calibox.dev', path: '/v1/ping?x=1' });

    expect(formatCaDate('2026-12-25T00:00:00Z')).toMatch(/^2026-12-2[45]$/);
    expect(formatFingerprint('AA:BB:CC:DD:EE:FF:00:11:22:33')).toBe('AA:BB:CC:DD:…:22:33');
    expect(formatBodyText('{"ok":true}', 'utf8', [['content-type', 'application/json']])).toEqual({
      text: '{\n  "ok": true\n}',
      isJson: true,
      previewTruncated: false,
    });
    expect(capTextForRender('hello')).toEqual({ text: 'hello', truncated: false });
    expect(hasRewriteDiff({ rewritten_url: 'https://b.test' })).toBe(true);
    expect(hasRewriteDiff({})).toBe(false);

    const decoded = decodeBase64Capped(btoa('Hello Calibox! 12345'));
    expect(decoded.truncated).toBe(false);
    const rows = buildHexDumpRows(decoded.bytes);
    expect(rows).toHaveLength(2);
    expect(rows[0].ascii).toContain('Hello Calibox!');

    // Capture API error classification & endpoints
    expect(isCaptureUnsupportedError(new CaptureApiError(501, 'Not Implemented'))).toBe(true);
    expect(isCaptureUnsupportedError(new CaptureApiError(500, 'Server Error'))).toBe(false);

    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ capture_enabled: true, mitm_enabled: false, max_entries: 500 }),
        {
          status: 200,
        },
      ),
    );
    expect((await fetchCaptureStatus(API_CONFIG)).capture_enabled).toBe(true);

    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ requests: [] }), { status: 200 }));
    await fetchCaptureRequests(API_CONFIG, { q: 'github', protocol: 'https', limit: 50 });

    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ id: 1 }), { status: 200 }));
    await createMitmRule(API_CONFIG, { name: 'r1', enabled: true });

    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ id: 2 }), { status: 200 }));
    await createRouteRule(API_CONFIG, { rule: 'DOMAIN,a.com,Proxy', slot: 'default' });

    // Rules, Users, Version APIs + hooks
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          rules: [
            { type: 'DOMAIN-SUFFIX', payload: 'github.com', proxy: 'Proxy' },
            { type: 'DOMAIN-SUFFIX', payload: 'google.com', proxy: 'Proxy' },
            { type: 'MATCH', payload: '', proxy: 'Proxy' },
          ],
        }),
        { status: 200 },
      ),
    );
    const rulesRes = await fetchRules(API_CONFIG);
    expect(rulesRes.rules).toHaveLength(3);

    const store = createStore();
    store.set(ruleFilterText, 'github');
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <JotaiProvider store={store}>{children}</JotaiProvider>
    );
    const { result: filteredRules } = renderHook(
      () => useFilteredRules(rulesRes.rules, 'DOMAIN-SUFFIX'),
      { wrapper },
    );
    expect(filteredRules.current).toHaveLength(1);
    expect(filteredRules.current[0].index).toBe(1);

    const { result: ruleTypes } = renderHook(() => useRuleTypes(rulesRes.rules));
    expect(ruleTypes.current[0]).toEqual(['DOMAIN-SUFFIX', 2]);

    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          users: {
            alice: {
              name: 'alice',
              id: null,
              upload: 10,
              download: 20,
              limit: null,
              remaining: null,
              active: 1,
            },
          },
        }),
        { status: 200 },
      ),
    );
    expect((await fetchUsers(API_CONFIG)).users.alice.download).toBe(20);

    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ version: 'calibox-core', meta: true }), { status: 200 }),
    );
    expect(await fetchVersion('/version', API_CONFIG)).toEqual({
      version: 'calibox-core',
      meta: true,
    });
  });
});
