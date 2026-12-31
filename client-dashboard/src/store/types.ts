import type { ClashAPIConfig } from '~/types';

export type ClashAPIConfigWithAddedAt = ClashAPIConfig & { addedAt?: number };
export type StateApp = {
  selectedClashAPIConfigIndex: number;
  clashAPIConfigs: ClashAPIConfigWithAddedAt[];

  latencyTestUrl: string;
  latencyTestTimeout: number;
  // expected HTTP status for the delay test (e.g. '200/204' or '200-299'); '' = don't send
  latencyTestExpectedStatus: string;
  providerHealthcheckTimeout: number;
  theme: string;
  // 强调色名，见 store/app.ts 的 ACCENTS
  accent: string;
  /** 旧的默认蓝色是否已换成新默认值 */
  accentMigrated: boolean;
  // 界面语言：'auto' | 'zh' | 'en'
  lang: string;

  collapsibleIsOpen: Record<string, boolean>;
  proxySortBy: string;
  hideUnavailableProxies: boolean;
  logStreamingPaused: boolean;
  proxiesLayout: string;
  proxyGroupByProvider: boolean;
  // 节点卡片上名称最多占几行（1 或 2）
  proxyNameLines: number;
  // 节点卡片最小宽度（px），0 = 自动（桌面 180、窄屏 140）
  proxyCardMinWidth: number;
};

export type ClashTunConfig = {
  enable: boolean;
  device?: string;
  stack?: string;
  'dns-hijack'?: string[];
  'auto-route'?: boolean;
  'auto-detect-interface'?: boolean;
  'strict-route'?: boolean;
  'forward-icmp'?: string;
  'endpoint-independent-nat'?: boolean;
  addresses?: string[];
  mtu?: number;
  linux?: {
    'route-mode'?: 'black' | 'white' | 'contra-tun' | 'all-tun';
    'auto-redirect'?: boolean;
    'include-interface'?: string[];
    'exclude-interface'?: string[];
    'exclude-uid'?: number[];
    'exclude-uid-range'?: string[];
    'routing-mark'?: number;
    'auto-redirect-input-mark'?: number;
  };
  'max-tcp-sessions'?: number;
  'max-udp-sessions'?: number;
};

export type CaliboxDnsConfig = {
  enable?: boolean;
  'dns-hijack'?: boolean;
  ipv6?: boolean;
  mode?: string;
  prefer?: 'ipv4' | 'ipv6' | 'default';
  ns?: string[];
  'base-ns'?: string[];
  'proxy-ns'?: string[];
  'update-ns'?: string[];
  cache?: {
    algorithm?: string;
    capacity?: number;
    retention?: number;
    ttl?: number;
    sliding?: boolean;
  };
  hosts?: {
    enable?: boolean;
    'use-system'?: boolean;
    'use-config'?: boolean;
  };
  'fake-ip'?: {
    'ipv4-range'?: string[];
    'ipv6-range'?: string[];
    mode?: string;
  };
};

export type CaliboxStatsConfig = {
  persist: boolean;
  history: boolean;
  users: boolean;
  connections: boolean;
  apps: boolean;
};

export type ClashGeneralConfig = {
  port?: number;
  'socks-port'?: number;
  'mixed-port'?: number;
  'tproxy-port'?: number;
  'allow-lan'?: boolean;
  mode: string;
  'mode-list'?: string[];
  'find-process'?: string;
  'log-level'?: string;
  sniffing?: boolean;
  'unified-delay'?: boolean;
  'persist-runtime-config'?: boolean;
  'persisted-overrides-count'?: number;
  tun?: ClashTunConfig;
  dns?: CaliboxDnsConfig;
  stats?: CaliboxStatsConfig;
};

export type CaliboxDnsPatch = {
  enable?: boolean;
  'dns-hijack'?: boolean;
  ipv6?: boolean;
  mode?: string;
  prefer?: 'ipv4' | 'ipv6' | 'default';
  ns?: string[];
  'base-ns'?: string[];
  'proxy-ns'?: string[];
  'update-ns'?: string[];
  cache?: {
    algorithm?: string;
  };
  'fake-ip'?: {
    'ipv4-range'?: string[];
    'ipv6-range'?: string[];
    mode?: string;
  };
};

export type TunPartial<T> = {
  [P in keyof T]?: NonNullable<T[P]> extends ClashTunConfig
    ? TunPartial<NonNullable<T[P]>>
    : NonNullable<T[P]> extends CaliboxStatsConfig
      ? Partial<NonNullable<T[P]>>
      : NonNullable<T[P]> extends CaliboxDnsConfig
        ? CaliboxDnsPatch
        : T[P];
};

///// store.proxies

type LatencyHistory = Array<{ time: string; delay: number }>;
type PrimitiveProxyType = 'Shadowsocks' | 'Snell' | 'Socks5' | 'Http' | 'Vmess' | string;

export type ProxyItem = {
  name: string;
  type: PrimitiveProxyType;
  udp: boolean;
  xudp?: boolean;
  /** l3、l4ut 或 l4t */
  layer?: string;
  /** 例如 adtp-ftcp-tls．协议没有可选的传输时不返回 */
  transport?: string;
  tfo: boolean;
  alive?: boolean;
  history: LatencyHistory;
  providerName?: string;
  all?: string[];
  now?: string;
  hidden?: boolean;
  icon?: string;
  'dialer-proxy'?: string;
  'switch-behavior'?: 'reset-conn' | 'keep-conn' | 'trans-conn';
  fixed?: string;
  testUrl?: string;
  expectedStatus?: string;
  extra?: Record<string, { alive?: boolean; history?: LatencyHistory }>;
};
export type ProxiesMapping = Record<string, ProxyItem>;
export type DelayMapping = Record<
  string,
  { number?: number; failed?: boolean; testing?: boolean; updatedAt?: number }
>;

///// store.configs

export type StateConfigs = {
  configs: ClashGeneralConfig;
  haveFetchedConfig: boolean;
};

///// store.modals

export type StateModals = {
  apiConfig: boolean;
};

//////

export type State = {
  app: StateApp;
  configs: StateConfigs;
  modals: StateModals;
};

export type GetStateFn = () => State;
export interface DispatchFn {
  (msg: string, change: (s: State) => void): void;
  // thunk：原样返回 action 的返回值，异步 thunk 可以把结果交回调用方
  <T>(action: (dispatch: DispatchFn, getState: GetStateFn) => T): T;
}
