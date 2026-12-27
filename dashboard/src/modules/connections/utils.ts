import { formatDistance, Locale } from 'date-fns';
import { enUS } from 'date-fns/locale';

import { ConnectionItem } from '~/api/connections';
import { FormattedConn } from '~/store/connections';

export type SourceMapItem = {
  reg: string;
  name: string;
};

/** 单元格的渲染形态，决定 ConnectionTable 走哪个分支 */
export type ConnectionColumnKind = 'ctrl' | 'host' | 'chip' | 'chain' | 'text';

export type ConnectionColumn = {
  id: string;
  /** i18n key */
  labelKey: string;
  /** 最小宽度（px）；grow 为空时即固定宽度 */
  width: number;
  /** >0 时参与剩余空间按比例分配 */
  grow?: number;
  /** grow 分配的上限（px）。到顶后余量让给别的列，都到顶就留白，避免宽屏下把几列撑得过分 */
  max?: number;
  align?: 'left' | 'right';
  kind: ConnectionColumnKind;
  sortable?: boolean;
  /** 数值列按数字比较，其余按 localeCompare */
  numeric?: boolean;
  /** 首次点该列时的方向，缺省为 asc */
  defaultSortDir?: SortDir;
};

export const ALL_SOURCE_IP = 'ALL_SOURCE_IP';
export const SOURCE_MAP_STORAGE_KEY = 'sourceMap';
export const COLUMNS_STORAGE_KEY = 'connColumns';
export const SETTINGS_STORAGE_KEY = 'connSettings';
export const SORT_STORAGE_KEY = 'connSort';

/** 全部可用列，同时也是「可用列」面板里的展示顺序 */
export const CONNECTION_COLUMNS: ConnectionColumn[] = [
  { id: 'ctrl', labelKey: 'c_ctrl', width: 58, kind: 'ctrl', sortable: false },
  { id: 'start', labelKey: 'c_time', width: 84, kind: 'text', numeric: true },
  { id: 'type', labelKey: 'c_type', width: 120, kind: 'chip' },
  { id: 'source', labelKey: 'c_source', width: 120, kind: 'text' },
  { id: 'host', labelKey: 'c_host', width: 100, grow: 1.6, max: 380, kind: 'host' },
  { id: 'rule', labelKey: 'c_rule', width: 70, grow: 1, max: 220, kind: 'chip' },
  { id: 'chains', labelKey: 'c_chains', width: 140, grow: 1.15, max: 280, kind: 'chain' },
  {
    id: 'downloadSpeedCurr',
    labelKey: 'c_dl_speed',
    width: 80,
    align: 'right',
    kind: 'text',
    numeric: true,
    defaultSortDir: 'desc',
  },
  {
    id: 'uploadSpeedCurr',
    labelKey: 'c_ul_speed',
    width: 80,
    align: 'right',
    kind: 'text',
    numeric: true,
    defaultSortDir: 'desc',
  },
  {
    id: 'download',
    labelKey: 'c_dl',
    width: 74,
    align: 'right',
    kind: 'text',
    numeric: true,
    defaultSortDir: 'desc',
  },
  {
    id: 'upload',
    labelKey: 'c_ul',
    width: 74,
    align: 'right',
    kind: 'text',
    numeric: true,
    defaultSortDir: 'desc',
  },
  { id: 'process', labelKey: 'c_process', width: 110, kind: 'text' },
  { id: 'chainNode', labelKey: 'c_node', width: 110, kind: 'text' },
  {
    id: 'sourcePort',
    labelKey: 'c_source_port',
    width: 72,
    align: 'right',
    kind: 'text',
    numeric: true,
  },
  { id: 'destinationIP', labelKey: 'c_destination_ip', width: 130, kind: 'text' },
  { id: 'network', labelKey: 'c_network', width: 70, kind: 'text' },
  { id: 'sniffHost', labelKey: 'c_sni', width: 130, kind: 'text' },
  { id: 'outboundType', labelKey: 'c_outbound_type', width: 84, kind: 'text' },
];

export const CONNECTION_COLUMN_MAP: Record<string, ConnectionColumn> = Object.fromEntries(
  CONNECTION_COLUMNS.map((column) => [column.id, column]),
);

export const CONNECTION_COLUMNS_DEFAULT: string[] = [
  'ctrl',
  'start',
  'type',
  'source',
  'host',
  'rule',
  'chains',
  'downloadSpeedCurr',
  'uploadSpeedCurr',
  'download',
  'upload',
];

export type SortDir = 'asc' | 'desc';
export type SortState = { key: string; dir: SortDir };
/** 默认按连接时长升序，也就是最新建立的连接排在最上面 */
export const SORT_DEFAULT: SortState = { key: 'start', dir: 'asc' };

export function getDefaultSortDir(key: string): SortDir {
  return CONNECTION_COLUMN_MAP[key]?.defaultSortDir ?? 'asc';
}

export type ConnectionSettings = {
  /** 匹配规则 / 代理链的正则，命中的连接不显示 */
  hideRegex: string;
  hideEnabled: boolean;
  /** 隐藏 mihomo 自己发起的内部连接（type 为 Inner，如 dialer-proxy 的前置一跳） */
  hideInner: boolean;
  /** 代理链显示每一跳而非只显示末端节点 */
  fullChain: boolean;
};

export const CONNECTION_SETTINGS_DEFAULT: ConnectionSettings = {
  hideRegex: 'DIRECT|dns-out',
  hideEnabled: false,
  hideInner: false,
  fullChain: false,
};

function readJSON<T>(key: string): T | null {
  const raw = localStorage.getItem(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function getInitialSourceMap(): SourceMapItem[] {
  return readJSON<SourceMapItem[]>(SOURCE_MAP_STORAGE_KEY) ?? [];
}

export function saveSourceMap(sourceMap: SourceMapItem[]) {
  localStorage.setItem(SOURCE_MAP_STORAGE_KEY, JSON.stringify(sourceMap));
}

export function getInitialColumns(): string[] {
  const saved = readJSON<string[]>(COLUMNS_STORAGE_KEY);
  if (!Array.isArray(saved)) return [...CONNECTION_COLUMNS_DEFAULT];
  // 存量数据里可能有已经不存在的列 id，过滤掉；全空则退回默认
  const valid = saved.filter((id) => CONNECTION_COLUMN_MAP[id]);
  return valid.length > 0 ? valid : [...CONNECTION_COLUMNS_DEFAULT];
}

export function saveColumns(columns: string[]) {
  localStorage.setItem(COLUMNS_STORAGE_KEY, JSON.stringify(columns));
}

export function getInitialSettings(): ConnectionSettings {
  return {
    ...CONNECTION_SETTINGS_DEFAULT,
    ...(readJSON<ConnectionSettings>(SETTINGS_STORAGE_KEY) ?? {}),
  };
}

export function saveSettings(settings: ConnectionSettings) {
  localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
}

export function getInitialSort(): SortState {
  const saved = readJSON<SortState>(SORT_STORAGE_KEY);
  if (!saved || !CONNECTION_COLUMN_MAP[saved.key]) return { ...SORT_DEFAULT };
  return { key: saved.key, dir: saved.dir === 'desc' ? 'desc' : 'asc' };
}

export function saveSort(sort: SortState) {
  localStorage.setItem(SORT_STORAGE_KEY, JSON.stringify(sort));
}

export function arrayToIdKv<T extends { id: string }>(items: T[]) {
  const result: Record<string, T> = {};
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    result[item.id] = item;
  }
  return result;
}

function hasSubstring(value: string | undefined, pattern: string) {
  return (value ?? '').toLowerCase().includes(pattern.toLowerCase());
}

/**
 * 「隐藏连接」用的正则。用户输入随时可能是半截的非法正则，编译失败时返回 null
 * 表示不过滤，而不是把整张表清空。
 */
export function buildHideRegExp(settings: ConnectionSettings): RegExp | null {
  if (!settings.hideEnabled) return null;
  const pattern = settings.hideRegex.trim();
  if (!pattern) return null;
  try {
    return new RegExp(pattern, 'i');
  } catch {
    return null;
  }
}

/** type 列格式化成了「Inner(tcp)」这样，按前缀认 */
export function isInnerConn(conn: FormattedConn): boolean {
  return conn.type.startsWith('Inner(');
}

export function filterConns(
  conns: FormattedConn[],
  keyword: string,
  sourceIp: string,
  hideRegExp: RegExp | null,
) {
  let result = conns;

  if (hideRegExp) {
    result = result.filter((conn) => !(hideRegExp.test(conn.chains) || hideRegExp.test(conn.rule)));
  }

  if (keyword !== '') {
    result = result.filter((conn) =>
      [
        conn.host,
        conn.sourceIP,
        conn.sourcePort,
        conn.destinationIP,
        conn.chains,
        conn.rule,
        conn.type,
        conn.network,
        conn.process,
      ].some((field) => hasSubstring(field, keyword)),
    );
  }

  if (sourceIp !== ALL_SOURCE_IP) {
    result = result.filter((conn) => conn.sourceIP === sourceIp);
  }

  return result;
}

export function sortConns(conns: FormattedConn[], sort: SortState): FormattedConn[] {
  const column = CONNECTION_COLUMN_MAP[sort.key];
  if (!column || column.sortable === false) return conns;

  const factor = sort.dir === 'desc' ? -1 : 1;
  return [...conns].sort((a, b) => {
    const x = (a as any)[sort.key];
    const y = (b as any)[sort.key];
    if (column.numeric) return (Number(x) - Number(y)) * factor;
    return String(x ?? '').localeCompare(String(y ?? '')) * factor;
  });
}

// getNameFromSource runs per connection per second; compile each pattern once.
// No `g` flag: a cached RegExp with `g` would make `.test` stateful (lastIndex).
const INVALID_SOURCE_REGEXP = /(?!)/;
const sourceRegExpCache = new Map<string, RegExp>();

export function getSourceRegExp(reg: string): RegExp {
  let regExp = sourceRegExpCache.get(reg);
  if (!regExp) {
    const pattern =
      reg.startsWith('/') && reg.endsWith('/') && reg.length > 1
        ? reg.slice(1, -1)
        : reg.replace(/^\//, '');
    if (!pattern) {
      regExp = INVALID_SOURCE_REGEXP;
    } else {
      try {
        regExp = new RegExp(pattern);
      } catch {
        regExp = INVALID_SOURCE_REGEXP;
      }
    }
    sourceRegExpCache.set(reg, regExp);
  }
  return regExp;
}

export function isValidSourceRegExp(reg: string): boolean {
  if (!reg || !reg.startsWith('/')) return true;
  return getSourceRegExp(reg) !== INVALID_SOURCE_REGEXP;
}

export function getNameFromSource(
  source: string,
  sourceMap: SourceMapItem[],
  defaultVal?: string,
): string {
  let sourceName = defaultVal ?? source;

  sourceMap.forEach(({ reg, name }) => {
    if (!reg) return;

    if (reg.startsWith('/')) {
      if (getSourceRegExp(reg).test(source) && name) {
        sourceName = `${name}(${source})`;
      }
    } else if (source === reg && name) {
      sourceName = `${name}(${source})`;
    }
  });

  return sourceName;
}

/** 面板只有英文，日期也固定用英文 */
export function getDateFnsLocale(): Locale {
  return enUS;
}

// formatDistance's output only depends on the elapsed time rounded to whole
// minutes, but computing it is relatively expensive and it runs per visible
// row per second — cache by (locale, minutes).
const elapsedTextCache = new Map<string, string>();
export function formatElapsed(ms: number, locale: Locale): string {
  const minutes = Math.round(ms / 60000);
  const key = `${locale.code}:${minutes}`;
  let text = elapsedTextCache.get(key);
  if (text === undefined) {
    text = formatDistance(minutes * 60000, 0, { locale });
    elapsedTextCache.set(key, text);
  }
  return text;
}

export function modifyChains(chains: string[]): string {
  if (!Array.isArray(chains) || chains.length === 0) {
    return '';
  }

  if (chains.length === 1) {
    return chains[0];
  }

  return `${chains[chains.length - 1]} -> ${chains[0]}`;
}

/** chains 数组是从末端节点往外层策略组排的，展示时反过来读更顺 */
export function formatFullChain(chains: string[]): string {
  if (!Array.isArray(chains) || chains.length === 0) return '';
  return [...chains].reverse().join(' → ');
}

function getOutboundType(node: string): string {
  if (node === 'DIRECT') return 'Direct';
  if (node.startsWith('REJECT') || node === 'PASS') return 'Reject';
  return 'Proxy';
}

function sameChains(a: readonly string[] | undefined, b: readonly string[]): boolean {
  if (!a || a.length !== b.length) return false;
  for (let i = 0; i < b.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function deriveChainFields(chainList: string[]) {
  const chainNode = chainList[0] ?? '';
  const chainGroup = chainList.length > 1 ? chainList[chainList.length - 1] : '';
  return {
    rawChains: chainList,
    chains: modifyChains(chainList),
    chainNode,
    chainGroup,
    chainsFull: formatFullChain(chainList),
    outboundType: getOutboundType(chainNode),
  };
}

export function formatConnectionDataItem(
  item: ConnectionItem,
  prevKv: Record<string, FormattedConn>,
  now: number,
  sourceMap: SourceMapItem[],
): FormattedConn {
  const { id, upload, download, start, chains, rule, rulePayload, metadata } = item;
  const prev = prevKv[id];
  const chainList = Array.isArray(chains) ? chains : [];

  if (prev) {
    const nextBase: FormattedConn = {
      ...prev,
      upload,
      download,
      start: now - prev.startTime,
      downloadSpeedCurr: download - prev.download,
      uploadSpeedCurr: upload - prev.upload,
    };
    // switch-behavior: trans-conn 热切节点或切换前置 dialer 时，内核在同一连接 id 上实时更新 chains
    if (sameChains(prev.rawChains, chainList)) {
      return nextBase;
    }
    if (
      prev.rawChains === undefined &&
      prev.chainNode === (chainList[0] ?? '') &&
      prev.chainsFull === formatFullChain(chainList)
    ) {
      nextBase.rawChains = chainList;
      return nextBase;
    }
    return {
      ...nextBase,
      ...deriveChainFields(chainList),
    };
  }

  const {
    host,
    destinationPort,
    destinationIP,
    remoteDestination,
    network,
    type,
    sourceIP,
    sourcePort,
    process,
    sniffHost,
  } = metadata;
  const host2 = host || destinationIP;
  const source = `${sourceIP}:${sourcePort}`;
  const startTime = new Date(start).valueOf();

  return {
    id,
    upload,
    download,
    start: now - startTime,
    startTime,
    ...deriveChainFields(chainList),
    rule: !rulePayload ? rule : `${rule} :: ${rulePayload}`,
    geosite: (/^geosite$/i.test(rule) && rulePayload) || '',
    ...metadata,
    host: `${host2}:${destinationPort}`,
    sniffHost: sniffHost || '-',
    type: `${type}(${network})`,
    source: getNameFromSource(sourceIP, sourceMap, source),
    downloadSpeedCurr: 0,
    uploadSpeedCurr: 0,
    process: process || '-',
    destinationIP: remoteDestination || destinationIP || host,
  };
}

export type ConnectionRuleMatchType =
  | 'DOMAIN-SUFFIX'
  | 'DOMAIN'
  | 'DOMAIN-KEYWORD'
  | 'DST-IP-CIDR'
  | 'PROCESS-NAME'
  | 'DST-PORT';

export const CONNECTION_RULE_MATCH_TYPES: ConnectionRuleMatchType[] = [
  'DOMAIN-SUFFIX',
  'DOMAIN',
  'DOMAIN-KEYWORD',
  'DST-IP-CIDR',
  'PROCESS-NAME',
  'DST-PORT',
];

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.cn',
  'net.cn',
  'org.cn',
  'gov.cn',
  'edu.cn',
  'com.hk',
  'edu.hk',
  'org.hk',
  'com.tw',
  'org.tw',
  'net.tw',
  'edu.tw',
  'gov.tw',
  'idv.tw',
  'co.jp',
  'ne.jp',
  'or.jp',
  'ac.jp',
  'go.jp',
  'com.au',
  'net.au',
  'org.au',
  'com.sg',
  'edu.sg',
  'co.kr',
  'or.kr',
  'com.br',
]);

export function stripHostPort(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed === '-') return '';
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 1) return trimmed.slice(1, closeIdx);
  }
  const firstColon = trimmed.indexOf(':');
  const lastColon = trimmed.lastIndexOf(':');
  if (firstColon > 0 && firstColon === lastColon) {
    return trimmed.slice(0, firstColon);
  }
  return trimmed.replace(/\.$/, '');
}

export function isIpv4Literal(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

export function isIpLiteral(host: string): boolean {
  if (!host) return false;
  return isIpv4Literal(host) || host.includes(':');
}

export function extractRegistrableDomain(domain: string): string {
  const clean = domain
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, '');
  if (!clean || isIpLiteral(clean)) return '';
  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) return clean;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

export type ConnectionRuleSuggestions = {
  defaultType: ConnectionRuleMatchType;
  byType: Record<ConnectionRuleMatchType, string>;
  suggestedTarget: string;
};

export function deriveConnectionRuleSuggestions(conn: FormattedConn): ConnectionRuleSuggestions {
  const hostCandidate = stripHostPort(conn.host);
  const sniffCandidate =
    conn.sniffHost && conn.sniffHost !== '-' ? stripHostPort(conn.sniffHost) : '';
  const domain = !isIpLiteral(hostCandidate)
    ? hostCandidate.toLowerCase()
    : !isIpLiteral(sniffCandidate)
      ? sniffCandidate.toLowerCase()
      : '';
  const rootDomain = domain ? extractRegistrableDomain(domain) : '';
  const keyword = rootDomain ? (rootDomain.split('.')[0] ?? '') : '';

  const rawIp =
    stripHostPort(conn.destinationIP || '') || (isIpLiteral(hostCandidate) ? hostCandidate : '');
  const ipCidr = rawIp
    ? rawIp.includes('/')
      ? rawIp
      : isIpv4Literal(rawIp)
        ? `${rawIp}/32`
        : rawIp.includes(':')
          ? `${rawIp}/128`
          : ''
    : '';

  const rawProcess = conn.process && conn.process !== '-' ? conn.process.trim() : '';
  const processName = rawProcess ? (rawProcess.split(/[\\/]/).pop() ?? rawProcess) : '';

  let dstPort = String(conn.destinationPort ?? '').trim();
  if (!dstPort && conn.host) {
    const m = /:(\d+)$/.exec(conn.host.trim());
    if (m) dstPort = m[1];
  }

  const byType: Record<ConnectionRuleMatchType, string> = {
    'DOMAIN-SUFFIX': rootDomain || domain,
    DOMAIN: domain,
    'DOMAIN-KEYWORD': keyword,
    'DST-IP-CIDR': ipCidr,
    'PROCESS-NAME': processName,
    'DST-PORT': dstPort,
  };

  let defaultType: ConnectionRuleMatchType = 'DOMAIN-SUFFIX';
  if (byType['DOMAIN-SUFFIX']) defaultType = 'DOMAIN-SUFFIX';
  else if (byType['DST-IP-CIDR']) defaultType = 'DST-IP-CIDR';
  else if (byType['PROCESS-NAME']) defaultType = 'PROCESS-NAME';
  else defaultType = 'DST-PORT';

  const suggestedTarget = conn.chainGroup || conn.chainNode || 'DIRECT';

  return { defaultType, byType, suggestedTarget };
}

export function buildRouteRuleExpression(
  matchType: ConnectionRuleMatchType,
  payload: string,
  target: string,
  noResolve: boolean,
): string {
  const cleanPayload = payload.trim();
  const cleanTarget = target.trim();
  if (!cleanPayload || !cleanTarget) return '';
  if (matchType === 'DST-IP-CIDR') {
    const ruleKind = cleanPayload.includes(':') ? 'DST-IP-CIDR6' : 'DST-IP-CIDR';
    return noResolve
      ? `${ruleKind},${cleanPayload},${cleanTarget},no-resolve`
      : `${ruleKind},${cleanPayload},${cleanTarget}`;
  }
  return `${matchType},${cleanPayload},${cleanTarget}`;
}

export function doesConnectionMatchRule(
  conn: FormattedConn,
  matchType: ConnectionRuleMatchType,
  payload: string,
): boolean {
  const needle = payload.trim().toLowerCase();
  if (!needle) return false;
  const hostOnly = stripHostPort(conn.host).toLowerCase();
  const sniOnly =
    conn.sniffHost && conn.sniffHost !== '-' ? stripHostPort(conn.sniffHost).toLowerCase() : '';

  switch (matchType) {
    case 'DOMAIN':
      return hostOnly === needle || sniOnly === needle;
    case 'DOMAIN-SUFFIX': {
      const clean = needle.replace(/^\.+/, '');
      return (
        hostOnly === clean ||
        hostOnly.endsWith(`.${clean}`) ||
        sniOnly === clean ||
        sniOnly.endsWith(`.${clean}`)
      );
    }
    case 'DOMAIN-KEYWORD':
      return hostOnly.includes(needle) || sniOnly.includes(needle);
    case 'DST-IP-CIDR': {
      const ipOnly = needle.split('/')[0] ?? '';
      return (
        stripHostPort(conn.destinationIP || '').toLowerCase() === ipOnly || hostOnly === ipOnly
      );
    }
    case 'PROCESS-NAME': {
      const proc = (conn.process ?? '').trim();
      const base = (proc.split(/[\\/]/).pop() ?? proc).toLowerCase();
      return base === needle || proc.toLowerCase() === needle;
    }
    case 'DST-PORT': {
      const port = String(conn.destinationPort ?? '');
      return port === needle || conn.host.endsWith(`:${needle}`);
    }
  }
}
