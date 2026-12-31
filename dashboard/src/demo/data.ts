import type {
  CapturedExchange,
  CaptureStatus,
  DynamicMitmRule,
  DynamicRouteRule,
  MitmHostsView,
} from '~/api/capture';
import type { DialerInfo } from '~/api/dialers';
import type { RuleItem } from '~/api/rules';
import type { ClashGeneralConfig, ProxiesMapping, ProxyItem } from '~/store/types';

// 演示后端的示例数据。全部为虚构内容，地址只用文档保留网段和 example 域名。

const now = Date.now();
const iso = (msAgo: number) => new Date(now - msAgo).toISOString();
const unix = (msAgo: number) => Math.floor((now - msAgo) / 1000);

const NODES: Array<
  [name: string, type: string, delay: number, transport?: string, dialer?: string]
> = [
  ['🇭🇰 Hong Kong 01', 'VLESS', 38, 'adtp-ftcp-tls'],
  ['🇭🇰 Hong Kong 01{relay}', 'VLESS', 52, 'adtp-ftcp-tls', 'relay'],
  ['🇭🇰 Hong Kong 02', 'Hysteria2', 41],
  ['🇯🇵 Tokyo 01', 'VLESS', 64, 'reality'],
  ['🇯🇵 Tokyo 01{relay}', 'VLESS', 71, 'reality', 'relay'],
  ['🇯🇵 Osaka 01', 'ss2022', 78, 'tcp'],
  ['🇸🇬 Singapore 01', 'LFP', 82, 'adtp-udp-quic'],
  ['🇸🇬 Singapore 02', 'Hysteria2', 88],
  ['🇹🇼 Taipei 01', 'ss2022', 57, 'adtp-udp'],
  ['🇺🇸 Los Angeles 01', 'VLESS', 156, 'dirtls'],
  ['🇺🇸 Seattle 01', 'WireGuard', 168],
  ['🇩🇪 Frankfurt 01', 'VLESS', 214, 'xhttp'],
  ['🇬🇧 London 01', 'Http', 0, 'tls'],
];

export const baseDelay = Object.fromEntries(NODES.map(([name, , delay]) => [name, delay]));

const nodeNames = NODES.map(([name]) => name);
const byFlag = (...flags: string[]) => nodeNames.filter((n) => flags.some((f) => n.startsWith(f)));

const layerOf = (type: string) => ({ LFP: 'l3', WireGuard: 'l3', Http: 'l4t' })[type] ?? 'l4ut';

function node([name, type, delay, transport, dialer]: (typeof NODES)[number]) {
  return {
    name,
    type,
    udp: layerOf(type) !== 'l4t',
    layer: layerOf(type),
    ...(transport ? { transport } : {}),
    tfo: false,
    alive: delay > 0,
    history: [{ time: iso(60_000), delay }],
    ...(dialer ? { 'dialer-proxy': dialer } : {}),
  };
}

function group(name: string, type: string, all: string[], selected = all[0]) {
  return { name, type, tfo: false, alive: true, history: [], all, now: selected };
}

const builtin = (name: string, type: string) => ({
  name,
  type,
  udp: type === 'Direct',
  ...(type === 'Direct' ? { layer: 'l3' } : {}),
  tfo: false,
  alive: true,
  history: [],
});

// 内核只有 select 与 dialer 两种组，/proxies 中都显示为 Selector
const groups = [
  group('Proxy', 'Selector', [...nodeNames, 'DIRECT'], '🇭🇰 Hong Kong 01'),
  group('AI', 'Selector', byFlag('🇺🇸', '🇯🇵', '🇸🇬'), '🇺🇸 Los Angeles 01'),
  group('Streaming', 'Selector', byFlag('🇸🇬', '🇹🇼', '🇭🇰'), '🇸🇬 Singapore 01'),
  group('Download', 'Selector', ['DIRECT', 'Proxy', ...byFlag('🇯🇵', '🇩🇪')], '🇯🇵 Tokyo 01'),
  group('relay', 'Selector', ['🇭🇰 Hong Kong 02', '🇹🇼 Taipei 01', 'DIRECT'], '🇭🇰 Hong Kong 02'),
];

export const proxies = Object.fromEntries(
  [
    group('GLOBAL', 'Selector', [...groups.map((g) => g.name), ...nodeNames, 'DIRECT', 'REJECT']),
    ...groups,
    ...NODES.map(node),
    builtin('DIRECT', 'Direct'),
    builtin('REJECT', 'Reject'),
  ].map((p) => [p.name, p as unknown as ProxyItem]),
) as ProxiesMapping;

export const dialers: Record<string, DialerInfo> = Object.fromEntries(
  NODES.map(([name, , , , dialer]) => {
    const target = dialer ?? 'DIRECT';
    const info: DialerInfo = {
      name,
      default: target,
      override: null,
      selected: target,
      now: target === 'relay' ? '🇭🇰 Hong Kong 02' : target,
      groups: dialer
        ? [{ name: 'relay', all: proxies.relay.all ?? [], now: proxies.relay.now ?? '' }]
        : [],
    };
    return [name, info];
  }),
);

export const rules: RuleItem[] = [
  ['DOMAIN-SUFFIX', 'lan', 'DIRECT'],
  ['GEOSITE', 'category-ads-all', 'REJECT'],
  ['GEOSITE', 'private', 'DIRECT'],
  ['DOMAIN-SUFFIX', 'ai.example.com', 'AI'],
  ['DOMAIN-SUFFIX', 'video.example.net', 'Streaming'],
  ['DOMAIN-KEYWORD', 'cdn', 'Download'],
  ['PROCESS-NAME', 'git', 'Proxy'],
  ['AND', '((NETWORK,UDP),(DST-PORT,443))', 'Proxy'],
  ['DST-IP-CIDR', '192.0.2.0/24', 'DIRECT'],
  ['GEOSITE', 'cn', 'DIRECT'],
  ['DST-GEOIP', 'cn', 'DIRECT'],
  ['MATCH', '', 'Proxy'],
].map(([type, payload, proxy]) => ({ type, payload, proxy }));

export const configs: ClashGeneralConfig = {
  port: 17890,
  'socks-port': 17891,
  'mixed-port': 17897,
  'allow-lan': false,
  mode: 'rule',
  'mode-list': ['rule', 'global', 'direct'],
  'find-process': 'always',
  'log-level': 'info',
  sniffing: true,
  'unified-delay': true,
  'persist-runtime-config': false,
  'persisted-overrides-count': 0,
  tun: {
    enable: true,
    device: 'calibox0',
    stack: 'system',
    'auto-route': true,
    'auto-detect-interface': true,
    'dns-hijack': ['any:53'],
    mtu: 9000,
  },
  dns: {
    enable: true,
    'dns-hijack': true,
    ipv6: true,
    mode: 'fake-ip',
    prefer: 'ipv4',
    ns: ['https://dns.example.com', 'udp://192.0.2.53'],
    cache: { algorithm: 'lru', capacity: 4096, ttl: 600, sliding: false },
    hosts: { enable: true, 'use-system': true, 'use-config': true },
    'fake-ip': { 'ipv4-range': ['198.18.0.0/15'], mode: 'sequential' },
  },
  stats: { persist: true, history: true, users: true, connections: true, apps: true },
};

/** 新连接从这里随机取 */
export const SITES: Array<{
  host: string;
  process: string;
  rule: string;
  payload: string;
  group: string;
  network?: 'udp';
}> = [
  {
    host: 'chat.ai.example.com',
    process: 'firefox',
    rule: 'DOMAIN-SUFFIX',
    payload: 'ai.example.com',
    group: 'AI',
  },
  {
    host: 'stream.video.example.net',
    process: 'mpv',
    rule: 'DOMAIN-SUFFIX',
    payload: 'video.example.net',
    group: 'Streaming',
  },
  {
    host: 'img.cdn.example.org',
    process: 'firefox',
    rule: 'DOMAIN-KEYWORD',
    payload: 'cdn',
    group: 'Download',
  },
  {
    host: 'git.example.com',
    process: 'git',
    rule: 'PROCESS-NAME',
    payload: 'git',
    group: 'Proxy',
  },
  {
    host: 'call.example.org',
    process: 'chromium',
    rule: 'AND',
    payload: '((NETWORK,UDP),(DST-PORT,443))',
    group: 'Proxy',
    network: 'udp',
  },
  {
    host: 'mirror.example.cn',
    process: 'pacman',
    rule: 'GEOSITE',
    payload: 'cn',
    group: 'DIRECT',
  },
  { host: 'api.example.com', process: 'curl', rule: 'MATCH', payload: '', group: 'Proxy' },
  { host: 'mail.example.com', process: 'thunderbird', rule: 'MATCH', payload: '', group: 'Proxy' },
];

export const users = [
  { name: 'alice', upload: 1.8e9, download: 24.6e9, limit: 100e9, active: 6 },
  { name: 'bob', upload: 0.9e9, download: 11.2e9, limit: 20e9, active: 2 },
  { name: 'carol', upload: 0.2e9, download: 3.4e9, limit: null, active: 0 },
];

export const captureStatus: CaptureStatus = {
  capture_enabled: true,
  mitm_enabled: true,
  ca_fingerprint: 'DE:MO:00:00:00:00:00:00',
  ca_ready: true,
  ca_source: 'cert.db',
  hosts_count: 2,
  rules_count: 1,
  captured_count: 0,
  max_entries: 1000,
};

export const mitmHosts: MitmHostsView = {
  hosts: ['*.example.com'],
  excluded_hosts: ['bank.example.com'],
  static_hosts: ['api.example.org'],
  static_excluded_hosts: [],
};

export const mitmRules: DynamicMitmRule[] = [
  {
    id: 1,
    name: 'Add debug header',
    rule: null,
    kind: 'request-header',
    pattern: '^https://api\\.example\\.com/',
    action: 'add',
    target: 'X-Debug',
    value: '1',
    enabled: true,
    priority: 0,
    note: null,
    created_at: unix(86_400_000),
    updated_at: unix(86_400_000),
  },
];

export const routeSlots = ['before', 'after'];

export const routeRules: DynamicRouteRule[] = [
  {
    id: 1,
    rule: 'DOMAIN-SUFFIX,docs.example.com,Proxy',
    enabled: true,
    priority: 0,
    slot: 'before',
    note: 'demo',
    created_at: unix(3_600_000),
    updated_at: unix(3_600_000),
  },
];

const EXCHANGES: Array<[method: string, path: string, status: number, body: string]> = [
  ['GET', 'https://api.example.com/v1/profile', 200, '{"name":"alice","plan":"demo"}'],
  ['POST', 'https://api.example.com/v1/messages', 201, '{"id":42,"ok":true}'],
  ['GET', 'https://api.example.org/items?page=2', 200, '{"items":[1,2,3],"next":3}'],
  ['GET', 'https://www.example.com/missing', 404, '{"error":"not found"}'],
  ['PUT', 'https://api.example.com/v1/settings', 204, ''],
  ['GET', 'https://api.example.org/health', 503, '{"error":"unavailable"}'],
];

export function makeExchange(id: number, msAgo = 0): CapturedExchange {
  const [method, url, status, body] = EXCHANGES[id % EXCHANGES.length];
  const requestBody = method === 'GET' ? null : '{"demo":true}';
  const host = new URL(url).host;
  const rewritten = url.startsWith('https://api.example.com/');
  return {
    id,
    timestamp: new Date(Date.now() - msAgo).toISOString(),
    protocol: 'http/2',
    method,
    scheme: 'https',
    host,
    url,
    status,
    duration_ms: 40 + ((id * 37) % 180),
    mitm: true,
    rewritten,
    matched_rules: rewritten ? ['Add debug header'] : [],
    request_size: requestBody?.length ?? 0,
    response_size: body.length,
    frame_count: 0,
    metadata: null,
    error: null,
    request_headers: [
      ['host', host],
      ['user-agent', 'demo/1.0'],
      ...(rewritten ? [['x-debug', '1'] as [string, string]] : []),
    ],
    response_headers: [['content-type', 'application/json']],
    request_body: requestBody,
    request_body_encoding: requestBody ? 'utf8' : 'none',
    request_body_truncated: false,
    response_body: body || null,
    response_body_encoding: body ? 'utf8' : 'none',
    response_body_truncated: false,
    rewrite_diff: null,
  };
}
