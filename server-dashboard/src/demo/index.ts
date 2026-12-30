import { isMap, parseDocument } from 'yaml';

import { base64UrlNoPadEncode } from '~/crypto/keys';

export const DEMO_ORIGIN = 'https://demo.invalid';
const DEMO_WS_ORIGIN = 'wss://demo.invalid';
export const DEMO_SECRET = 'demo-token';

// Deterministic synthetic 32-byte demo REALITY private key (invented bytes 1..32, never used on any real host).
const DEMO_REALITY_PRIV = base64UrlNoPadEncode(
  Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 11) & 0xff),
);

const INITIAL_DEMO_YAML = `version: 2
# Synthetic demo server configuration (example.com / 192.0.2.0/24 only)
config:
  mode: direct
  log-level: info

stats:
  persist: true
  history: true
  users: true
  connections: true

api:
  enable: true
  listen: '127.0.0.1:29090'
  secret: '${DEMO_SECRET}'
  manage: true
  ui: ./server-dashboard/public

users:
  # Operator accounts with lifetime traffic quotas
  - name: operator-a
    id: 101
    traffic-limit: 200GiB
    uuid: '11111111-2222-4333-8444-555555555555'
    short-id: '01a2b3c4'
    password: 'demo-user-a-credential-placeholder'
  - name: operator-b
    id: 102
    traffic-limit: 80GiB
    uuid: '22222222-3333-4444-8555-666666666666'
    short-id: '09f8e7d6'
    password: 'demo-user-b-credential-placeholder'
  - name: unlimited-ops
    uuid: '33333333-4444-4555-8666-777777777777'
    password: 'demo-user-c-credential-placeholder'

inbounds:
  - name: vless-reality
    type: vless
    listen: '0.0.0.0:443'
    users:
      - user: operator-a
      - user: operator-b
      - user: unlimited-ops
    transport:
      type: reality
      config:
        private-key: '${DEMO_REALITY_PRIV}'
        server-names:
          - cover.example.com
        target: 'cover.example.com:443'
        flow: xtls-rprx-vision

  - name: hy2-quic
    type: hy2
    listen: '0.0.0.0:8443'
    users:
      - user: operator-a
      - user: operator-b
    tls:
      alpn: [h3]
      certs:
        - cert-file: ./certs/example.com.pem
          key-file: ./certs/example.com.key
    ext:
      hop-ports: '20000-20008'

  - name: tuic-main
    type: tuic
    listen: '0.0.0.0:9443'
    users:
      - user: operator-a
      - user: unlimited-ops
    congestion-control: bbr
    tls:
      alpn: [h3]
      certs:
        - cert-file: ./certs/example.com.pem
          key-file: ./certs/example.com.key

  - name: ss2022-edge
    type: ss2022
    listen: '0.0.0.0:8388'
    cipher: 2022-blake3-aes-128-gcm
    password: 'AAECAwQFBgcICQoLDA0ODw=='

route:
  - 'DST-IP-CIDR,192.0.2.0/24,REJECT'
  - 'MATCH,DIRECT'
`;

function simpleHexHash(text: string): string {
  // Deterministic 64-char hex revision for the synchronous in-browser demo mock.
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  const base = h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  return base.repeat(4);
}

function validateDemoYaml(content: string): string | null {
  const lines = content.replace(/^\uFEFF/, '').replace(/^[\r\n]+/, '');
  const firstNl = lines.indexOf('\n');
  const firstLine = firstNl >= 0 ? lines.slice(0, firstNl) : lines;
  const body = firstLine.startsWith('version:') ? lines.slice(firstNl + 1) : content;

  const doc = parseDocument(body);
  if (doc.errors.length > 0) {
    return `invalid YAML configuration: ${doc.errors[0].message}`;
  }
  if (!doc.contents || !isMap(doc.contents)) {
    return 'invalid YAML configuration: top level must be a mapping';
  }
  const js = (doc.toJS() ?? {}) as Record<string, unknown>;
  const api = js.api && typeof js.api === 'object' ? (js.api as Record<string, unknown>) : {};
  if (!api.enable) {
    return 'refusing to disable api.enable; edit the configuration file on disk to turn off the API';
  }
  if (typeof api.secret !== 'string' || !api.secret.trim()) {
    return 'refusing to remove api.secret; remote configuration management requires api.secret';
  }
  if (!api.manage) {
    return 'refusing to disable api.manage; edit the configuration file on disk to turn off remote configuration management';
  }
  if (!Array.isArray(js.inbounds) || js.inbounds.length === 0) {
    return 'inbounds and route required';
  }
  if (!Array.isArray(js.route) || js.route.length === 0) {
    return 'inbounds and route required';
  }
  return null;
}

interface DemoState {
  yaml: string;
  revision: string;
  secret: string;
  startedAt: string;
  upTotal: number;
  downTotal: number;
  connections: Array<{
    id: string;
    start: string;
    user: string;
    inbound: string;
    network: string;
    sourceIP: string;
    sourcePort: string;
    host: string;
    destinationIP: string;
    destinationPort: string;
    upload: number;
    download: number;
  }>;
}

function createInitialDemoState(): DemoState {
  const startedAt = new Date(Date.now() - 1000 * 60 * 60 * 38).toISOString();
  return {
    yaml: INITIAL_DEMO_YAML,
    revision: simpleHexHash(INITIAL_DEMO_YAML),
    secret: DEMO_SECRET,
    startedAt,
    upTotal: 18_420_000_000,
    downTotal: 94_650_000_000,
    connections: [
      {
        id: '101',
        start: new Date(Date.now() - 95_000).toISOString(),
        user: 'operator-a',
        inbound: 'vless-reality',
        network: 'tcp',
        sourceIP: '192.0.2.14',
        sourcePort: '52410',
        host: 'api.example.com',
        destinationIP: '192.0.2.201',
        destinationPort: '443',
        upload: 428_900,
        download: 14_820_400,
      },
      {
        id: '102',
        start: new Date(Date.now() - 42_000).toISOString(),
        user: 'operator-b',
        inbound: 'hy2-quic',
        network: 'udp',
        sourceIP: '192.0.2.29',
        sourcePort: '60112',
        host: 'media.example.com',
        destinationIP: '192.0.2.202',
        destinationPort: '443',
        upload: 1_240_000,
        download: 38_910_000,
      },
      {
        id: '103',
        start: new Date(Date.now() - 14_000).toISOString(),
        user: 'unlimited-ops',
        inbound: 'tuic-main',
        network: 'tcp',
        sourceIP: '192.0.2.44',
        sourcePort: '49320',
        host: 'pkg.example.com',
        destinationIP: '192.0.2.203',
        destinationPort: '443',
        upload: 92_100,
        download: 5_110_300,
      },
    ],
  };
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

export function installDemoBackend(): void {
  const state = createInitialDemoState();
  try {
    if (
      !sessionStorage.getItem('calibox.server-dashboard.secret') &&
      !localStorage.getItem('calibox.server-dashboard.secret')
    ) {
      sessionStorage.setItem('calibox.server-dashboard.secret', DEMO_SECRET);
      localStorage.setItem('calibox.server-dashboard.base-url', DEMO_ORIGIN);
    }
    if (!localStorage.getItem('calibox.server-dashboard.public-host')) {
      localStorage.setItem('calibox.server-dashboard.public-host', 'edge.example.com');
    }
  } catch {}

  const realFetch = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (!rawUrl.startsWith(`${DEMO_ORIGIN}/`)) {
      return realFetch(input, init);
    }

    const url = new URL(rawUrl);
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers);
    const auth = headers.get('Authorization') ?? '';
    if (auth !== `Bearer ${state.secret}`) {
      return jsonResponse({ message: 'Unauthorized' }, 401);
    }

    if (url.pathname === '/version' && method === 'GET') {
      return jsonResponse({ version: 'calibox-core 0.1.3 (demo)', premium: false, meta: true });
    }

    if (url.pathname === '/warnings' && method === 'GET') {
      return jsonResponse({
        warnings: [
          {
            code: 'priv.tcp_cc.kernel_default',
            severity: 'warning',
            feature: 'tcp-cc',
            target: 'inbound:vless-reality',
            'required-caps': ['CAP_BPF', 'CAP_NET_ADMIN'],
            action: 'ignore',
            message:
              'synthetic demo warning: eBPF congestion control not loaded; using kernel TCP congestion control',
          },
        ],
      });
    }

    if (url.pathname === '/config/file' && method === 'GET') {
      return jsonResponse({
        content: state.yaml,
        revision: state.revision,
        writable: true,
      });
    }

    if (url.pathname === '/config/file/check' && method === 'POST') {
      const body = JSON.parse(String(init?.body ?? '{}')) as { content?: string };
      const err = validateDemoYaml(body.content ?? '');
      if (err) return jsonResponse({ message: err }, 400);
      return new Response(null, { status: 204 });
    }

    if (url.pathname === '/config/file' && method === 'PUT') {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        content?: string;
        revision?: string;
        apply?: boolean;
      };
      if (body.revision !== state.revision) {
        return jsonResponse(
          { message: 'configuration file changed on disk; reload before saving' },
          409,
        );
      }
      const nextContent = body.content ?? '';
      const err = validateDemoYaml(nextContent);
      if (err) return jsonResponse({ message: err }, 400);
      state.yaml = nextContent;
      state.revision = simpleHexHash(nextContent);
      const parsed = (parseDocument(nextContent.replace(/^version:.*\n/, '')).toJS() ??
        {}) as Record<string, any>;
      if (body.apply && typeof parsed?.api?.secret === 'string' && parsed.api.secret.trim()) {
        state.secret = parsed.api.secret.trim();
      }
      return jsonResponse({ revision: state.revision });
    }

    if (url.pathname === '/users' && method === 'GET') {
      const GiB = 1024 ** 3;
      return jsonResponse({
        users: {
          'operator-a': {
            name: 'operator-a',
            id: '101',
            upload: Math.round(11.4 * GiB),
            download: Math.round(62.8 * GiB),
            limit: 200 * GiB,
            remaining: Math.round((200 - 74.2) * GiB),
            active: state.connections.filter((c) => c.user === 'operator-a').length,
          },
          'operator-b': {
            name: 'operator-b',
            id: '102',
            upload: Math.round(4.1 * GiB),
            download: Math.round(23.5 * GiB),
            limit: 80 * GiB,
            remaining: Math.round((80 - 27.6) * GiB),
            active: state.connections.filter((c) => c.user === 'operator-b').length,
          },
          'unlimited-ops': {
            name: 'unlimited-ops',
            id: null,
            upload: Math.round(2.9 * GiB),
            download: Math.round(8.3 * GiB),
            limit: null,
            remaining: null,
            active: state.connections.filter((c) => c.user === 'unlimited-ops').length,
          },
        },
      });
    }

    if (url.pathname === '/stats' && method === 'GET') {
      return jsonResponse({
        startedAt: state.startedAt,
        config: { persist: true, history: true, users: true, connections: true, apps: false },
        uploadTotal: state.upTotal,
        downloadTotal: state.downTotal,
        up: 384_200,
        down: 2_940_000,
        activeConnections: state.connections.length,
        closedConnections: 1842,
        totalConnections: 1842 + state.connections.length,
        inbounds: [
          {
            key: 'vless-reality',
            upload: 10_900_000_000,
            download: 58_100_000_000,
            connections: 1120,
            active: 1,
          },
          {
            key: 'hy2-quic',
            upload: 5_200_000_000,
            download: 27_400_000_000,
            connections: 510,
            active: 1,
          },
          {
            key: 'tuic-main',
            upload: 1_900_000_000,
            download: 7_800_000_000,
            connections: 164,
            active: 1,
          },
          {
            key: 'ss2022-edge',
            upload: 420_000_000,
            download: 1_350_000_000,
            connections: 48,
            active: 0,
          },
        ],
        outbounds: [
          {
            key: 'DIRECT',
            upload: state.upTotal,
            download: state.downTotal,
            connections: 1845,
            active: state.connections.length,
          },
        ],
        users: [
          {
            key: 'operator-a',
            upload: 12_240_000_000,
            download: 67_430_000_000,
            connections: 1050,
            active: 1,
          },
          {
            key: 'operator-b',
            upload: 4_400_000_000,
            download: 25_230_000_000,
            connections: 580,
            active: 1,
          },
          {
            key: 'unlimited-ops',
            upload: 3_110_000_000,
            download: 8_910_000_000,
            connections: 215,
            active: 1,
          },
        ],
        domains: [],
      });
    }

    if (url.pathname === '/stats/history' && method === 'GET') {
      const step = (url.searchParams.get('step') as '5m' | '1h' | '1d') ?? '1h';
      const by = url.searchParams.get('by') ?? 'users';
      const key = url.searchParams.get('key');
      const stepMs = step === '5m' ? 300_000 : step === '1h' ? 3_600_000 : 86_400_000;
      const now = Math.floor(Date.now() / stepMs) * stepMs;
      const scale = key ? 0.45 : 1;
      const points = Array.from({ length: 12 }, (_, idx) => {
        const start = new Date(now - (11 - idx) * stepMs).toISOString();
        const factor = ((idx * 5 + 3) % 7) + 2;
        return {
          start,
          upload: Math.round(factor * 140_000_000 * scale),
          download: Math.round(factor * 820_000_000 * scale),
          connections: Math.max(4, Math.round(factor * 19 * scale)),
        };
      });
      const keys =
        by === 'inbounds'
          ? [
              {
                key: 'vless-reality',
                upload: 10_900_000_000,
                download: 58_100_000_000,
                connections: 1120,
              },
              {
                key: 'hy2-quic',
                upload: 5_200_000_000,
                download: 27_400_000_000,
                connections: 510,
              },
              {
                key: 'tuic-main',
                upload: 1_900_000_000,
                download: 7_800_000_000,
                connections: 164,
              },
              { key: 'ss2022-edge', upload: 420_000_000, download: 1_350_000_000, connections: 48 },
            ]
          : [
              {
                key: 'operator-a',
                upload: 12_240_000_000,
                download: 67_430_000_000,
                connections: 1050,
              },
              {
                key: 'operator-b',
                upload: 4_400_000_000,
                download: 25_230_000_000,
                connections: 580,
              },
              {
                key: 'unlimited-ops',
                upload: 3_110_000_000,
                download: 8_910_000_000,
                connections: 215,
              },
            ];
      return jsonResponse({
        enabled: true,
        persist: true,
        step,
        from: points[0].start,
        to: new Date(now + stepMs).toISOString(),
        first: points[0].start,
        startedAt: state.startedAt,
        upload: points.reduce((s, p) => s + p.upload, 0),
        download: points.reduce((s, p) => s + p.download, 0),
        connections: points.reduce((s, p) => s + p.connections, 0),
        points,
        ...(key ? {} : { keys }),
      });
    }

    if (url.pathname === '/stats/history' && method === 'DELETE') {
      return new Response(null, { status: 204 });
    }

    if (url.pathname === '/connections' && method === 'GET') {
      return jsonResponse(buildConnectionsPayload(state));
    }

    if (url.pathname === '/connections' && method === 'DELETE') {
      state.connections = [];
      return new Response(null, { status: 204 });
    }

    if (url.pathname.startsWith('/connections/') && method === 'DELETE') {
      const id = decodeURIComponent(url.pathname.slice('/connections/'.length));
      state.connections = state.connections.filter((c) => c.id !== id);
      return new Response(null, { status: 204 });
    }

    return jsonResponse({ message: 'Not found' }, 404);
  };

  class DemoWebSocket extends EventTarget {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    readyState = DemoWebSocket.CONNECTING;
    readonly url: string;
    private timer: ReturnType<typeof setInterval> | null = null;

    constructor(urlRaw: string) {
      super();
      this.url = urlRaw;
      const parsed = new URL(urlRaw);
      if (parsed.searchParams.get('token') !== state.secret) {
        setTimeout(() => {
          this.readyState = DemoWebSocket.CLOSED;
          this.dispatchEvent(new Event('error'));
          this.dispatchEvent(new Event('close'));
        }, 20);
        return;
      }

      setTimeout(() => {
        if (this.readyState !== DemoWebSocket.CONNECTING) return;
        this.readyState = DemoWebSocket.OPEN;
        this.dispatchEvent(new Event('open'));
        this.pushSample(parsed.pathname, parsed.searchParams);
        this.timer = setInterval(
          () => this.pushSample(parsed.pathname, parsed.searchParams),
          parsed.pathname === '/logs' ? 1800 : 1000,
        );
      }, 20);
    }

    private emit(payload: unknown) {
      if (this.readyState !== DemoWebSocket.OPEN) return;
      this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
    }

    private pushSample(pathname: string, params: URLSearchParams) {
      if (pathname === '/traffic') {
        const up = 180_000 + Math.floor((Date.now() % 7000) * 42);
        const down = 1_450_000 + Math.floor((Date.now() % 9000) * 240);
        state.upTotal += up;
        state.downTotal += down;
        this.emit({ up, down, upTotal: state.upTotal, downTotal: state.downTotal });
      } else if (pathname === '/memory') {
        this.emit({ inuse: 44_200_000 + (Date.now() % 5) * 131072, oslimit: 1_073_741_824 });
      } else if (pathname === '/connections') {
        for (const c of state.connections) {
          c.upload += 12_400;
          c.download += 98_200;
        }
        this.emit(buildConnectionsPayload(state));
      } else if (pathname === '/logs') {
        const levelFilter = params.get('level') ?? 'info';
        const samples: Array<{ type: 'debug' | 'info' | 'warning' | 'error'; payload: string }> = [
          {
            type: 'info',
            payload: 'tcp inbound=vless-reality outbound=DIRECT dst=api.example.com:443',
          },
          {
            type: 'info',
            payload: 'udp inbound=hy2-quic outbound=DIRECT dst=media.example.com:443',
          },
          {
            type: 'debug',
            payload: 'reality handshake verified sni=cover.example.com peer=192.0.2.14',
          },
          { type: 'warning', payload: 'quic idle timeout peer=192.0.2.88 inbound=tuic-main' },
        ];
        const rank = { debug: 0, info: 1, warning: 2, error: 3, silent: 4 } as const;
        const minRank = rank[levelFilter as keyof typeof rank] ?? 1;
        const pick = samples[Math.floor(Date.now() / 1800) % samples.length];
        if (rank[pick.type] >= minRank) {
          this.emit(pick);
        }
      }
    }

    close() {
      if (this.timer) clearInterval(this.timer);
      this.timer = null;
      if (this.readyState !== DemoWebSocket.CLOSED) {
        this.readyState = DemoWebSocket.CLOSED;
        this.dispatchEvent(new Event('close'));
      }
    }
  }

  const NativeWS = window.WebSocket;
  window.WebSocket = new Proxy(NativeWS, {
    construct(Target, args: [string | URL, (string | string[])?]) {
      const raw = String(args[0]);
      if (raw.startsWith(`${DEMO_WS_ORIGIN}/`)) {
        return new DemoWebSocket(raw) as unknown as WebSocket;
      }
      return new Target(...args);
    },
  });
}

function buildConnectionsPayload(state: DemoState) {
  return {
    uploadTotal: state.upTotal,
    downloadTotal: state.downTotal,
    inbounds: {
      'vless-reality': { upload: 10_900_000_000, download: 58_100_000_000 },
      'hy2-quic': { upload: 5_200_000_000, download: 27_400_000_000 },
      'tuic-main': { upload: 1_900_000_000, download: 7_800_000_000 },
      'ss2022-edge': { upload: 420_000_000, download: 1_350_000_000 },
    },
    outbounds: {
      DIRECT: { upload: state.upTotal, download: state.downTotal },
    },
    connections: state.connections.map((c) => ({
      id: c.id,
      start: c.start,
      metadata: {
        network: c.network,
        type: c.inbound,
        inboundName: c.inbound,
        user: c.user,
        protocol: 'tls',
        host: c.host,
        destinationIP: c.destinationIP,
        destinationPort: c.destinationPort,
        sourceIP: c.sourceIP,
        sourcePort: c.sourcePort,
      },
      chains: ['DIRECT'],
      rule: 'MATCH',
      rulePayload: '',
      upload: c.upload,
      download: c.download,
    })),
  };
}
