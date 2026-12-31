import type { CapturedExchange } from '~/api/capture';
import type { ConnectionItem } from '~/api/connections';
import type { StatsBucket } from '~/api/stats';

import * as data from './data';

/**
 * GitHub Pages 演示用的浏览器内后端，只在 `vite build --mode demo` 时打包。
 * 只接管发往 DEMO_ORIGIN 的请求，其他地址照常走网络，所以演示页也能连接真实内核。
 */
export const DEMO_ORIGIN = 'https://demo.invalid';

const VERSION = 'calibox-core demo';
const rand = (min: number, max: number) => min + Math.random() * (max - min);
const pick = <T>(list: T[]) => list[Math.floor(Math.random() * list.length)];
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/* ---------- 状态 ---------- */

const { proxies, dialers, configs } = data;
let connections: ConnectionItem[] = [];
let exchanges: CapturedExchange[] = Array.from({ length: 12 }, (_, i) =>
  data.makeExchange(12 - i, (i + 1) * 9000),
);
let nextExchangeId = 13;
let nextRuleId = 100;
let connectionSeq = 0;
let closedConnections = 1280;
const startedTotals = { up: 2.9e9, down: 39.2e9 };
const totals = { ...startedTotals };
const speed = { up: 0, down: 0 };

/** 沿着组的当前选择走到叶子节点，chains 的顺序与内核一致：叶子在前 */
function resolveChains(name: string): string[] {
  const chain: string[] = [];
  for (let cur: string | undefined = name; cur && !chain.includes(cur); cur = proxies[cur]?.now) {
    chain.unshift(cur);
  }
  return chain;
}

function openConnection(ageMs = 0): ConnectionItem {
  const site = pick(data.SITES);
  connectionSeq += 1;
  return {
    id: `demo-${connectionSeq}`,
    metadata: {
      network: site.network ?? 'tcp',
      type: 'Socks5',
      sourceIP: '127.0.0.1',
      sourcePort: String(40000 + (connectionSeq % 20000)),
      destinationIP: `203.0.113.${1 + (connectionSeq % 250)}`,
      remoteDestination: '',
      destinationPort: '443',
      host: site.host,
      sniffHost: site.host,
      process: site.process,
      processPath: `/usr/bin/${site.process}`,
    },
    upload: Math.round(rand(1e3, 2e5)),
    download: Math.round(rand(1e4, 2e7)),
    start: new Date(Date.now() - ageMs).toISOString(),
    chains: resolveChains(site.group),
    rule: site.rule,
    rulePayload: site.payload,
  };
}

for (let i = 0; i < 18; i++) connections.push(openConnection(rand(2e3, 9e5)));

function tick() {
  speed.up = 0;
  speed.down = 0;
  for (const c of connections) {
    if (Math.random() < 0.5) continue;
    const down = Math.round(rand(0, c.metadata.process === 'mpv' ? 2.5e6 : 3e5));
    const up = Math.round(down * rand(0.02, 0.2));
    c.download += down;
    c.upload += up;
    speed.down += down;
    speed.up += up;
  }
  totals.up += speed.up;
  totals.down += speed.down;
  if (connections.length > 10 && Math.random() < 0.4) {
    connections.splice(Math.floor(Math.random() * connections.length), 1);
    closedConnections += 1;
  }
  if (connections.length < 26 && Math.random() < 0.5) connections.push(openConnection());
}
setInterval(tick, 1000);

/* ---------- 快照 ---------- */

const connectionsPayload = () => ({
  downloadTotal: totals.down,
  uploadTotal: totals.up,
  connections,
});

function buckets(keyOf: (c: ConnectionItem) => string): StatsBucket[] {
  const map = new Map<string, StatsBucket>();
  for (const c of connections) {
    const key = keyOf(c);
    const b = map.get(key) ?? { key, upload: 0, download: 0, connections: 0, active: 0 };
    b.upload += c.upload;
    b.download += c.download;
    b.connections += 1;
    b.active += 1;
    map.set(key, b);
  }
  return [...map.values()].sort((a, b) => b.download - a.download);
}

const startedAt = Date.now() - 3 * 86_400_000;
const isoLocal = (ms: number) => {
  const offset = -new Date(ms).getTimezoneOffset();
  const abs = Math.abs(offset);
  const two = (n: number) => String(n).padStart(2, '0');
  const zone = `${offset < 0 ? '-' : '+'}${two(Math.floor(abs / 60))}:${two(abs % 60)}`;
  return new Date(ms + offset * 60_000).toISOString().slice(0, 19) + zone;
};

const statsPayload = () => ({
  config: configs.stats,
  startedAt: isoLocal(startedAt),
  uploadTotal: totals.up,
  downloadTotal: totals.down,
  up: speed.up,
  down: speed.down,
  activeConnections: connections.length,
  closedConnections,
  totalConnections: closedConnections + connections.length,
  outbounds: buckets((c) => c.chains[0]),
  inbounds: buckets(() => 'local-socks'),
  apps: buckets((c) => c.metadata.process ?? '').map((b) => ({ ...b, process: b.key, uid: 1000 })),
  users: data.users.map(({ name, upload, download, active }) => ({
    key: name,
    upload,
    download,
    active,
    connections: active,
  })),
  domains: buckets((c) => c.metadata.host),
});

/* 流量历史：按时间算出固定的伪随机数，刷新后形状不变 */
const historyFrom = Date.now() - 200 * 86_400_000;
const noise = (n: number) => {
  const x = Math.sin(n * 12.9898) * 43758.5453;
  return x - Math.floor(x);
};
const shape = (text: string) => [...text].reduce((n, c) => (n * 31 + c.charCodeAt(0)) % 997, 7);

function hourTraffic(ms: number, share: number) {
  const hour = new Date(ms).getHours();
  const busy = hour < 7 ? 0.04 : hour < 18 ? 0.4 : 1;
  const day = 0.2 + 1.6 * noise(Math.floor(ms / 86_400_000)) ** 2;
  const spike = noise(ms / 3_600_000) ** 3;
  if (noise(ms / 3_600_000 + 5) < (hour < 7 ? 0.6 : 0.12)) return 0;
  return 1.6e9 * busy * day * spike * share;
}

function historyPayload(q: URLSearchParams) {
  const step = (q.get('step') ?? '1d') as '5m' | '1h' | '1d';
  const size = step === '1d' ? 0 : step === '1h' ? 3_600_000 : 300_000;
  const time = (raw: string | null, end: boolean, fallback: number) => {
    if (!raw) return fallback;
    if (/^\d+$/.test(raw)) return Number(raw) * 1000;
    const [y, m, d] = raw.split('-').map(Number);
    return new Date(y, m - 1, d + (end ? 1 : 0)).getTime();
  };
  const to = time(q.get('to'), true, Date.now());
  let from = time(q.get('from'), false, to - 7 * 86_400_000);
  if (q.get('scope') === 'runtime') from = Math.max(from, startedAt);
  const oldest = step === '5m' ? 2 : step === '1h' ? 90 : 200;
  const first = Math.max(historyFrom, Date.now() - oldest * 86_400_000);
  const key = q.get('key');
  const share = key ? 0.05 + (shape(key) % 30) / 100 : 1;
  const points = new Map<string, { upload: number; download: number; connections: number }>();
  const tick = step === '5m' ? 300_000 : 3_600_000;
  for (
    let ms = Math.ceil(Math.max(from, first) / tick) * tick;
    ms < Math.min(to, Date.now());
    ms += tick
  ) {
    const scale = step === '5m' ? noise(ms / 300_000) / 6 : 1;
    const download = Math.round(hourTraffic(Math.floor(ms / 3_600_000) * 3_600_000, share) * scale);
    if (!download) continue;
    const start = size
      ? isoLocal(ms)
      : `${isoLocal(ms).slice(0, 11)}00:00:00${isoLocal(ms).slice(19)}`;
    const p = points.get(start) ?? { upload: 0, download: 0, connections: 0 };
    p.download += download;
    p.upload += Math.round(download * (0.04 + 0.1 * noise(ms)));
    p.connections += Math.round(20 * noise(ms + 1)) + 1;
    points.set(start, p);
  }
  const list = [...points].map(([start, p]) => ({ start, ...p }));
  const sum = (k: 'upload' | 'download' | 'connections') => list.reduce((n, p) => n + p[k], 0);
  const by = q.get('by') as 'domains' | 'apps' | 'outbounds' | 'inbounds' | 'users' | null;
  const all = { upload: sum('upload'), download: sum('download'), connections: sum('connections') };
  const names = by ? statsPayload()[by].map((b) => b.key) : [];
  const weights = names.map((n) => 1 + ((shape(n) + Math.floor(from / 3_600_000)) % 40));
  const weight = weights.reduce((a, b) => a + b, 0);
  return {
    enabled: configs.stats?.history,
    persist: configs.stats?.persist,
    step,
    from: isoLocal(from),
    to: isoLocal(to),
    first: isoLocal(first),
    startedAt: isoLocal(startedAt),
    ...all,
    points: list,
    keys:
      by && !key
        ? names
            .map((name, i) => ({
              key: name,
              upload: Math.round((all.upload * weights[i]) / weight),
              download: Math.round((all.download * weights[i]) / weight),
              connections: Math.round((all.connections * weights[i]) / weight),
            }))
            .sort((a, b) => b.download - a.download)
        : undefined,
  };
}

const usersPayload = () => ({
  users: Object.fromEntries(
    data.users.map((u) => [
      u.name,
      {
        ...u,
        id: null,
        remaining: u.limit === null ? null : Math.max(0, u.limit - u.upload - u.download),
      },
    ]),
  ),
});

const captureStatusPayload = () => ({
  ...data.captureStatus,
  hosts_count: data.mitmHosts.hosts.length + data.mitmHosts.static_hosts.length,
  rules_count: data.mitmRules.length,
  captured_count: exchanges.length,
});

/* ---------- HTTP ---------- */

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
const noContent = () => new Response(null, { status: 204 });
const fail = (status: number, message: string) => json({ message }, status);

/** 超时节点在内核里返回 504 */
async function measure(name: string): Promise<number> {
  const leaf = resolveChains(name)[0];
  const base = leaf === 'DIRECT' ? 12 : (data.baseDelay[leaf] ?? 0);
  await sleep(rand(150, 700));
  const delay = base ? Math.round(base * rand(0.9, 1.25)) : 0;
  const item = proxies[leaf];
  if (item) {
    item.alive = delay > 0;
    item.history = [...item.history, { time: new Date().toISOString(), delay }].slice(-10);
  }
  return delay;
}

function applyPatch(target: Record<string, unknown>, patch: Record<string, unknown>) {
  for (const [key, value] of Object.entries(patch)) {
    const prev = target[key];
    if (isRecord(value) && isRecord(prev)) applyPatch(prev, value);
    else target[key] = value;
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

/** 路由规则与重写规则的增删改接口形状相同 */
function crud<T extends { id: number }>(
  list: T[],
  defaults: Omit<T, 'id'>,
  method: string,
  id: string | undefined,
  body: Record<string, unknown>,
) {
  const stamp = Math.floor(Date.now() / 1000);
  if (id === undefined) {
    const item = { ...defaults, ...body, id: nextRuleId++, created_at: stamp, updated_at: stamp };
    list.push(item as unknown as T);
    return json(item);
  }
  const index = list.findIndex((r) => r.id === Number(id));
  if (index < 0) return fail(404, 'Not found');
  if (method === 'DELETE') {
    list.splice(index, 1);
    return noContent();
  }
  Object.assign(list[index], body, { updated_at: stamp });
  return json(list[index]);
}

function listExchanges(q: URLSearchParams) {
  const text = q.get('q')?.toLowerCase();
  const before = Number(q.get('before_id') ?? Infinity);
  return exchanges
    .filter(
      (e) =>
        e.id < before &&
        (!text || e.url.toLowerCase().includes(text)) &&
        (!q.get('protocol') || e.protocol === q.get('protocol')) &&
        (!q.get('host') || e.host.includes(q.get('host') ?? '')) &&
        (!q.get('method') || e.method === q.get('method')) &&
        (!q.get('status') || String(e.status) === q.get('status')) &&
        (!q.get('mitm') || String(e.mitm) === q.get('mitm')) &&
        (!q.get('rewritten') || String(e.rewritten) === q.get('rewritten')),
    )
    .slice(0, Number(q.get('limit') ?? 100));
}

async function handle(url: URL, method: string, body: Record<string, unknown>): Promise<Response> {
  const [root, second, third, fourth] = url.pathname.slice(1).split('/').map(decodeURIComponent);

  switch (`${method} /${root}`) {
    case 'GET /version':
      return json({ version: VERSION, meta: true, premium: false });
    case 'GET /rules':
      return json({ rules: data.rules });
    case 'GET /users':
      return json(usersPayload());
    case 'GET /stats':
      if (second === 'history') return json(historyPayload(url.searchParams));
      return json(statsPayload());
    case 'DELETE /stats':
      if (second === 'history') return noContent();
      totals.up = 0;
      totals.down = 0;
      closedConnections = 0;
      return noContent();
    case 'GET /connections':
      return json(connectionsPayload());
    case 'DELETE /connections':
      closedConnections += second ? 1 : connections.length;
      connections = second ? connections.filter((c) => c.id !== second) : [];
      return noContent();
  }

  if (root === 'proxies') {
    if (!second) return json({ proxies });
    const item = proxies[second];
    if (!item) return fail(404, 'Proxy not found');
    if (third === 'delay') {
      const delay = await measure(second);
      return delay ? json({ delay }) : fail(504, 'Timeout');
    }
    if (method === 'PUT') {
      const name = String(body.name);
      if (!item.all?.includes(name)) return fail(400, 'Proxy does not exist');
      item.now = name;
      return noContent();
    }
    return json(item);
  }

  if (root === 'group' && second && third === 'delay') {
    const names = proxies[second]?.all;
    if (!names) return fail(404, 'Group not found');
    const results = await Promise.all(names.map(async (n) => [n, await measure(n)] as const));
    return json(Object.fromEntries(results.filter(([, delay]) => delay > 0)));
  }

  if (root === 'dialers') {
    if (!second) return json({ dialers });
    const d = dialers[second];
    if (!d) return fail(404, 'Dialer not found');
    d.override = method === 'PUT' ? String(body.name) : null;
    d.selected = d.override ?? d.default;
    d.now = resolveChains(d.selected)[0];
    return noContent();
  }

  if (root === 'configs') {
    if (second === 'overrides') {
      if (method === 'DELETE') return noContent();
      return json({ persist_enabled: false, yaml_default: false, count: 0, items: [] });
    }
    if (method === 'GET') return json(configs);
    if (method === 'PATCH') applyPatch(configs as unknown as Record<string, unknown>, body);
    return noContent();
  }

  if (root === 'dns' && second === 'query') {
    const name = url.searchParams.get('name') ?? '';
    const v6 = url.searchParams.get('type') === 'AAAA';
    const type = v6 ? 28 : 1;
    return json({
      Status: 0,
      TC: false,
      RD: true,
      RA: true,
      AD: false,
      CD: false,
      Question: [{ name, type }],
      Answer: [{ name, type, TTL: 300, data: v6 ? '2001:db8::1' : '203.0.113.10' }],
    });
  }

  if (root === 'cache') return noContent();
  if (root === 'restart' || root === 'upgrade') {
    return fail(501, 'Not available in the demo / 演示环境不支持此操作');
  }

  if (root === 'capture') {
    if (second === 'status') {
      if (method === 'PATCH') Object.assign(data.captureStatus, body);
      return json(captureStatusPayload());
    }
    if (second === 'requests') {
      if (method === 'DELETE') {
        exchanges = [];
        return noContent();
      }
      if (!third) return json({ requests: listExchanges(url.searchParams) });
      const id = Number(third);
      if (fourth === 'frames') {
        return json({ exchange_id: id, total: 0, offset: 0, limit: 100, frames: [] });
      }
      const found = exchanges.find((e) => e.id === id);
      return found ? json(found) : fail(404, 'Not found');
    }
  }

  if (root === 'mitm') {
    if (second === 'hosts') {
      if (method === 'PUT') Object.assign(data.mitmHosts, body);
      return json(data.mitmHosts);
    }
    if (second === 'rules') {
      if (method === 'GET') return json({ rules: data.mitmRules });
      const defaults = {
        name: '',
        rule: null,
        kind: null,
        pattern: null,
        action: null,
        target: null,
        value: null,
        enabled: true,
        priority: 0,
        note: null,
        created_at: 0,
        updated_at: 0,
      };
      return crud(data.mitmRules, defaults, method, third, body);
    }
    if (second === 'ca' && !third) {
      return json({
        source: 'cert.db',
        common_name: 'Calibox Demo CA',
        fingerprint: data.captureStatus.ca_fingerprint,
        not_before: null,
        not_after: null,
        ready: true,
      });
    }
    return fail(501, 'Not available in the demo / 演示环境不支持此操作');
  }

  if (root === 'route') {
    if (second === 'slots') return json({ slots: data.routeSlots });
    if (second === 'rules') {
      if (method === 'GET') return json({ slots: data.routeSlots, rules: data.routeRules });
      const defaults = {
        rule: '',
        enabled: true,
        priority: 0,
        slot: data.routeSlots[0],
        note: null,
        created_at: 0,
        updated_at: 0,
      };
      return crud(data.routeRules, defaults, method, third, body);
    }
  }

  return fail(404, 'Not found');
}

/* ---------- WebSocket ---------- */

function logLine() {
  const site = pick(data.SITES);
  const [leaf] = resolveChains(site.group);
  const roll = Math.random();
  if (roll < 0.06) return { type: 'warning', payload: `dial ${site.host}:443 timeout, retrying` };
  if (roll < 0.25) return { type: 'debug', payload: `dns ${site.host} A 203.0.113.10 ttl=300` };
  const match = site.payload ? `${site.rule}(${site.payload})` : site.rule;
  return {
    type: 'info',
    payload: `[${(site.network ?? 'tcp').toUpperCase()}] 127.0.0.1 (${site.process}) --> ${site.host}:443 match ${match} using ${site.group}[${leaf}]`,
  };
}

const LEVELS = ['debug', 'info', 'warning', 'error'];

/** 每个流的推送间隔与取值，返回 null 表示这次不推送 */
const streams: Record<string, { every: number; next: (q: URLSearchParams) => unknown }> = {
  '/connections': { every: 1000, next: connectionsPayload },
  '/traffic': {
    every: 1000,
    next: () => ({ ...speed, upTotal: totals.up, downTotal: totals.down }),
  },
  '/memory': { every: 1000, next: () => ({ inuse: Math.round(rand(22e6, 26e6)), oslimit: 0 }) },
  '/logs': {
    every: 700,
    next: (q) => {
      const line = logLine();
      return LEVELS.indexOf(line.type) >= LEVELS.indexOf(q.get('level') ?? 'info') ? line : null;
    },
  },
  '/capture/ws': {
    every: 5000,
    next: () => {
      if (!data.captureStatus.capture_enabled) return null;
      const item = data.makeExchange(nextExchangeId++);
      exchanges = [item, ...exchanges].slice(0, 200);
      return { type: 'exchange', data: item };
    },
  },
};

class DemoWebSocket extends EventTarget {
  readyState: number = WebSocket.CONNECTING;
  private timer?: ReturnType<typeof setInterval>;

  constructor(url: URL) {
    super();
    const stream = streams[url.pathname];
    setTimeout(() => {
      if (this.readyState !== WebSocket.CONNECTING) return;
      if (!stream) {
        this.close();
        return;
      }
      this.readyState = WebSocket.OPEN;
      this.dispatchEvent(new Event('open'));
      const push = () => {
        const payload = stream.next(url.searchParams);
        if (payload === null) return;
        this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
      };
      push();
      this.timer = setInterval(push, stream.every);
    }, 0);
  }

  send() {}

  close() {
    if (this.readyState === WebSocket.CLOSED) return;
    clearInterval(this.timer);
    this.readyState = WebSocket.CLOSED;
    setTimeout(() => this.dispatchEvent(new Event('close')), 0);
  }
}

/* ---------- 安装 ---------- */

const realFetch = window.fetch.bind(window);
window.fetch = async (input, init) => {
  const raw = input instanceof Request ? input.url : String(input);
  if (!raw.startsWith(`${DEMO_ORIGIN}/`)) return realFetch(input, init);
  init?.signal?.throwIfAborted();
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
  return handle(new URL(raw), init?.method ?? 'GET', body);
};

const demoSocketOrigin = DEMO_ORIGIN.replace(/^http/, 'ws');
window.WebSocket = new Proxy(window.WebSocket, {
  construct(Target, args: [string | URL, (string | string[])?]) {
    const url = new URL(args[0], window.location.href);
    return url.origin === demoSocketOrigin ? new DemoWebSocket(url) : new Target(...args);
  },
});
