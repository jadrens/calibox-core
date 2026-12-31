export class ApiHttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiHttpError';
    this.status = status;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isConflict(): boolean {
    return this.status === 409;
  }
}

export interface VersionResponse {
  version: string;
  premium?: boolean;
  meta?: boolean;
}

export interface RuntimeWarningItem {
  code: string;
  severity: string;
  feature: string;
  target: string;
  'required-caps': string[];
  action: string;
  from?: string;
  to?: string;
  message: string;
}

export interface WarningsResponse {
  warnings: RuntimeWarningItem[];
  capabilities?: Record<string, boolean>;
}

export interface UserRuntimeSnapshot {
  name: string;
  id: string | null;
  upload: number;
  download: number;
  limit: number | null;
  remaining: number | null;
  active: number;
}

export interface UsersResponse {
  users: Record<string, UserRuntimeSnapshot>;
}

export interface StatsBucket {
  key: string;
  upload: number;
  download: number;
  connections: number;
  active: number;
}

export interface StatsResponse {
  startedAt: string;
  config: {
    persist: boolean;
    history: boolean;
    users: boolean;
    connections: boolean;
    apps: boolean;
  };
  uploadTotal: number;
  downloadTotal: number;
  up: number;
  down: number;
  activeConnections: number;
  closedConnections: number;
  totalConnections: number;
  inbounds: StatsBucket[];
  outbounds: StatsBucket[];
  users: StatsBucket[];
  domains: StatsBucket[];
}

export interface StatsHistoryPoint {
  start: string;
  upload: number;
  download: number;
  connections: number;
}

export interface StatsHistoryKeyTotal {
  key: string;
  upload: number;
  download: number;
  connections: number;
}

export interface StatsHistoryResponse {
  enabled: boolean;
  persist: boolean;
  step: '5m' | '1h' | '1d';
  from: string;
  to: string;
  first: string | null;
  startedAt: string;
  upload: number;
  download: number;
  connections: number;
  points: StatsHistoryPoint[];
  keys?: StatsHistoryKeyTotal[];
}

export interface ConnectionMetadata {
  network: string;
  type: string;
  inboundName?: string;
  user: string | null;
  protocol: string | null;
  host: string;
  sniffHost?: string;
  destinationIP: string;
  destinationPort: string;
  sourceIP: string;
  sourcePort: string;
  process?: string;
}

export interface ConnectionItem {
  id: string;
  start: string;
  metadata: ConnectionMetadata;
  chains: string[];
  rule: string;
  rulePayload: string;
  upload: number;
  download: number;
}

export interface ConnectionsSnapshot {
  uploadTotal: number;
  downloadTotal: number;
  inbounds?: Record<string, { upload: number; download: number }>;
  outbounds?: Record<string, { upload: number; download: number }>;
  connections: ConnectionItem[];
}

export interface TrafficTick {
  up: number;
  down: number;
  upTotal?: number;
  downTotal?: number;
}

export interface MemoryTick {
  inuse: number;
  oslimit: number;
}

export interface ConfigFileSnapshot {
  content: string;
  revision: string;
}

export type ServiceAction = 'start' | 'stop' | 'restart' | 'enable' | 'disable';

export interface PanelStatus {
  panel: string;
  /** Installed version, or null if the program cannot run. */
  core: string | null;
  service: { state: string; enabled: boolean } | null;
  error: string | null;
}

export interface JournalLine {
  /** Microseconds since 1970. */
  time: number;
  level: 'debug' | 'info' | 'warning' | 'error';
  text: string;
}

export interface PanelSettings {
  listen: string;
  tls: boolean;
  cert: string | null;
  key: string | null;
  core: string;
  config: string;
  service: string;
}

export interface PanelSettingsChange {
  listen: string;
  cert: string | null;
  key: string | null;
  'new-password': string | null;
  password: string;
}

export interface PutConfigFilePayload {
  content: string;
  revision: string;
  apply: boolean;
}

export interface PutConfigFileResult {
  revision: string;
}

export interface StatsHistoryQuery {
  scope?: 'all' | 'runtime';
  step?: '5m' | '1h' | '1d';
  by?: 'users' | 'inbounds' | 'outbounds' | 'domains';
  key?: string;
  from?: string;
  to?: string;
  limit?: number;
}

/** The panel serves its own page. Only the demo sets another address. */
export function panelOrigin(): string {
  const attr = document.getElementById('app')?.getAttribute('data-base-url')?.trim();
  return attr || window.location.origin;
}

function buildUrl(
  baseUrl: string,
  path: string,
  params: Record<string, string | number | undefined> = {},
): URL {
  const url = new URL(baseUrl + path);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') {
      url.searchParams.set(k, String(v));
    }
  }
  return url;
}

/**
 * Talks to calibox-panel: `/api` is the panel itself, and `/core` leads to the web API of the
 * core. The session is a cookie that scripts cannot read.
 */
export class ServerApiClient {
  readonly baseUrl: string;

  constructor(baseUrl: string = panelOrigin()) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  private async request<T>(
    method: string,
    path: string,
    options?: {
      params?: Record<string, string | number | undefined>;
      body?: unknown;
    },
  ): Promise<T> {
    const url = buildUrl(this.baseUrl, path, options?.params).toString();
    const headers: Record<string, string> = { 'X-Calibox-Panel': '1' };
    let bodyText: string | undefined;
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyText = JSON.stringify(options.body);
    }

    const res = await globalThis.fetch(url, {
      method,
      headers,
      body: bodyText,
    });

    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const text = await res.text();
        if (text) {
          try {
            const parsed = JSON.parse(text) as { message?: unknown };
            if (typeof parsed?.message === 'string' && parsed.message.trim()) {
              msg = parsed.message.trim();
            } else {
              msg = text.slice(0, 300);
            }
          } catch {
            msg = text.slice(0, 300);
          }
        }
      } catch {}
      throw new ApiHttpError(res.status, msg);
    }

    if (res.status === 204) {
      return undefined as T;
    }
    return (await res.json()) as T;
  }

  login(password: string): Promise<void> {
    return this.request<void>('POST', '/api/login', { body: { password } });
  }

  logout(): Promise<void> {
    return this.request<void>('POST', '/api/logout');
  }

  getStatus(): Promise<PanelStatus> {
    return this.request<PanelStatus>('GET', '/api/status');
  }

  controlService(action: ServiceAction): Promise<void> {
    return this.request<void>('POST', '/api/service', { body: { action } });
  }

  getLogs(after: string | null): Promise<{ lines: JournalLine[]; cursor: string | null }> {
    return this.request('GET', '/api/logs', { params: { after: after ?? undefined } });
  }

  getSettings(): Promise<PanelSettings> {
    return this.request<PanelSettings>('GET', '/api/settings');
  }

  putSettings(change: PanelSettingsChange): Promise<{ url: string }> {
    return this.request<{ url: string }>('PUT', '/api/settings', { body: change });
  }

  getVersion(): Promise<VersionResponse> {
    return this.request<VersionResponse>('GET', '/core/version');
  }

  getWarnings(): Promise<WarningsResponse> {
    return this.request<WarningsResponse>('GET', '/core/warnings');
  }

  getUsers(): Promise<UsersResponse> {
    return this.request<UsersResponse>('GET', '/core/users');
  }

  getStats(scope: 'all' | 'runtime' = 'all'): Promise<StatsResponse> {
    return this.request<StatsResponse>('GET', '/core/stats', { params: { scope } });
  }

  resetStats(): Promise<void> {
    return this.request<void>('DELETE', '/core/stats');
  }

  getStatsHistory(query: StatsHistoryQuery): Promise<StatsHistoryResponse> {
    return this.request<StatsHistoryResponse>('GET', '/core/stats/history', {
      params: {
        scope: query.scope,
        step: query.step,
        by: query.by,
        key: query.key,
        from: query.from,
        to: query.to,
        limit: query.limit,
      },
    });
  }

  clearStatsHistory(): Promise<void> {
    return this.request<void>('DELETE', '/core/stats/history');
  }

  getConnectionsSnapshot(): Promise<ConnectionsSnapshot> {
    return this.request<ConnectionsSnapshot>('GET', '/core/connections');
  }

  closeConnection(id: string): Promise<void> {
    return this.request<void>('DELETE', `/core/connections/${encodeURIComponent(id)}`);
  }

  closeAllConnections(): Promise<void> {
    return this.request<void>('DELETE', '/core/connections');
  }

  getConfigFile(): Promise<ConfigFileSnapshot> {
    return this.request<ConfigFileSnapshot>('GET', '/api/config');
  }

  checkConfigFile(content: string): Promise<void> {
    return this.request<void>('POST', '/api/config/check', {
      body: { content },
    });
  }

  putConfigFile(payload: PutConfigFilePayload): Promise<PutConfigFileResult> {
    return this.request<PutConfigFileResult>('PUT', '/api/config', {
      body: payload,
    });
  }

  subscribeWebSocket<T>(
    path: string,
    params: Record<string, string | number | undefined>,
    onMessage: (data: T) => void,
    onStateChange?: (connected: boolean) => void,
  ): () => void {
    let closed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (closed || typeof WebSocket === 'undefined') return;
      const url = buildUrl(this.baseUrl, `/core${path}`, params);
      url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
      try {
        ws = new WebSocket(url.toString());
      } catch {
        onStateChange?.(false);
        reconnectTimer = setTimeout(connect, 2000);
        return;
      }

      ws.addEventListener('open', () => {
        if (!closed) onStateChange?.(true);
      });

      ws.addEventListener('message', (event) => {
        if (closed || typeof event.data !== 'string') return;
        try {
          const parsed = JSON.parse(event.data) as T;
          onMessage(parsed);
        } catch {}
      });

      const scheduleReconnect = () => {
        if (closed) return;
        onStateChange?.(false);
        if (reconnectTimer === null) {
          reconnectTimer = setTimeout(() => {
            reconnectTimer = null;
            connect();
          }, 2000);
        }
      };

      ws.addEventListener('close', scheduleReconnect);
      ws.addEventListener('error', () => {
        try {
          ws?.close();
        } catch {}
      });
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
      }
      try {
        ws?.close();
      } catch {}
    };
  }
}
