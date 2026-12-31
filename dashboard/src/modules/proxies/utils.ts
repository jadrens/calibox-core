import { DelayMapping, ProxiesMapping, ProxyItem } from '~/store/types';

export const PROXY_SORT_OPTIONS = [
  ['Natural', 'order_natural'],
  ['NameAsc', 'order_name_asc'],
  ['NameDesc', 'order_name_desc'],
] as const;

/** 搜索框分词：空格分隔，任一词命中即算命中 */
export function parseFilterSegments(filterText: string): string[] {
  if (typeof filterText !== 'string') return [];
  return filterText
    .toLowerCase()
    .split(' ')
    .map((x) => x.trim())
    .filter((x) => !!x);
}

/** 无搜索词时一律视为命中 */
export function matchesFilter(name: string, segments: string[]): boolean {
  if (segments.length === 0) return true;
  const lower = name.toLowerCase();
  return segments.some((seg) => lower.indexOf(seg) > -1);
}

/**
 * 排序设置在 UI 上拆成「维度 + 方向」两层：分段控件选维度，
 * 再次点击同一维度切换升/降序。store 里仍然只存原来那 5 个值。
 */
export type ProxySortKey = 'Natural' | 'Name';

export function getProxySortKey(proxySortBy: string): ProxySortKey {
  if (proxySortBy.startsWith('Name')) return 'Name';
  return 'Natural';
}

/** 「原始顺序」没有方向，返回 null */
export function getProxySortDirection(proxySortBy: string): 'Asc' | 'Desc' | null {
  if (proxySortBy.endsWith('Desc')) return 'Desc';
  if (proxySortBy.endsWith('Asc')) return 'Asc';
  return null;
}

/** 点击某个维度后的下一个 proxySortBy：切维度时用升序，点当前维度则反向 */
export function nextProxySortBy(proxySortBy: string, key: ProxySortKey): string {
  if (key === 'Natural') return 'Natural';
  if (getProxySortKey(proxySortBy) !== key) return `${key}Asc`;
  return getProxySortDirection(proxySortBy) === 'Asc' ? `${key}Desc` : `${key}Asc`;
}

/** 测速超时的常用档位（毫秒） */
export const LATENCY_TIMEOUT_PRESETS = [2000, 5000, 10000];

/** 订阅健康检查超时的常用档位（毫秒） */
export const HEALTHCHECK_TIMEOUT_PRESETS = [5000, 10000, 20000];

/** 把当前值并进档位里，避免旧配置里的自定义值在分段控件上「没有选中项」 */
export function withCurrentTimeout(presets: number[], current: number): number[] {
  if (!current || presets.includes(current)) return presets;
  return [...presets, current].sort((a, b) => a - b);
}

export function splitItemsByLayout<T>(items: T[], layout: string) {
  if (layout !== 'double') {
    return [items];
  }

  const left: T[] = [];
  const right: T[] = [];
  items.forEach((item, index) => {
    if (index % 2 === 0) {
      left.push(item);
    } else {
      right.push(item);
    }
  });

  return [left, right];
}

const historyLatencyCache = new WeakMap<ProxyItem, { number: number }>();

export function getProxyLatency(
  proxies: ProxiesMapping,
  delay: DelayMapping,
  name: string,
  visited = new Set<string>(),
) {
  if (visited.has(name)) return undefined;
  visited.add(name);

  const latency = delay[name];
  if (latency && (latency.testing || typeof latency.number === 'number' || latency.failed)) {
    return latency;
  }

  const proxy = proxies[name];
  if (proxy && proxy.now && proxies[proxy.now]) {
    return getProxyLatency(proxies, delay, proxy.now, visited);
  }

  const delayFromHistory = proxy?.history?.[proxy.history.length - 1]?.delay;
  if (typeof delayFromHistory === 'number' && delayFromHistory > 0) {
    // 按节点对象缓存，否则每次渲染都是新对象，节点卡片的 memo 永远不命中
    let cached = historyLatencyCache.get(proxy);
    if (!cached) {
      cached = { number: delayFromHistory };
      historyLatencyCache.set(proxy, cached);
    }
    return cached;
  }

  return latency;
}

// see all types:
// https://github.com/Dreamacro/clash/blob/master/constant/adapters.go
export const NonProxyTypes = [
  'Direct',
  'Fallback',
  'Reject',
  'RejectDrop',
  'Pass',
  'Compatible',
  'Dns',
  'Selector',
  'URLTest',
  'LoadBalance',
  'Relay',
  'Unknown',
];

const NON_PROXY_TYPES_LOWER = new Set(NonProxyTypes.map((type) => type.toLowerCase()));

function isNonProxyType(type?: string): boolean {
  return Boolean(type && NON_PROXY_TYPES_LOWER.has(type.toLowerCase()));
}

/**
 * 组名按它们在 GLOBAL 组里的顺序排；同时挑出「真正的节点」（非组、非内置类型），
 * 后者是可以单独测速的那批。
 */
export function retrieveGroupNamesFrom(proxies: ProxiesMapping): [string[], string[]] {
  let groupNames: string[] = [];
  let globalAll: string[] | undefined;
  const proxyNames: string[] = [];
  for (const prop in proxies) {
    const p = proxies[prop];
    if (p.all && Array.isArray(p.all)) {
      if (!p.hidden) {
        groupNames.push(prop);
      }
      if (prop === 'GLOBAL') {
        globalAll = Array.from(p.all);
      }
    } else if (!isNonProxyType(p.type)) {
      proxyNames.push(prop);
    }
  }
  if (globalAll) {
    globalAll.push('GLOBAL');
    groupNames = groupNames
      .map((name): [number, string] => [globalAll.indexOf(name), name])
      .sort((a, b) => a[0] - b[0])
      .map(([, name]) => name);
  }
  return [groupNames, proxyNames];
}

// 结尾的 [abc] 是抽屉名，前面的 xxx 不能为空
const DRAWER_NAME_RE = /^(.*\S)\s*\[([^[\]]+)\]$/;

/** 拆开「xxx[abc]」形式的组名：drawer 是抽屉名 abc，label 是组在抽屉里显示的短名 xxx */
export function parseDrawerName(name: string): { drawer: string; label: string } | null {
  const m = DRAWER_NAME_RE.exec(name);
  if (!m) return null;
  const drawer = m[2].trim();
  return drawer ? { drawer, label: m[1] } : null;
}

export type GroupDrawerEntry = { kind: 'drawer'; name: string; members: string[] };
export type GroupListEntry = { kind: 'group'; name: string } | GroupDrawerEntry;

/**
 * 组名形如 xxx[abc] 的组收进抽屉 abc。抽屉占它第一个成员原来的位置，
 * 成员之间保持原有顺序。
 */
export function groupIntoDrawers(groupNames: string[]): GroupListEntry[] {
  const entries: GroupListEntry[] = [];
  const drawers = new Map<string, GroupDrawerEntry>();
  for (const name of groupNames) {
    const parsed = parseDrawerName(name);
    if (!parsed) {
      entries.push({ kind: 'group', name });
      continue;
    }
    let drawer = drawers.get(parsed.drawer);
    if (!drawer) {
      drawer = { kind: 'drawer', name: parsed.drawer, members: [] };
      drawers.set(parsed.drawer, drawer);
      entries.push(drawer);
    }
    drawer.members.push(name);
  }
  return entries;
}

type DelayEntry = DelayMapping[string];

function sameDelayEntry(a: DelayEntry, b: DelayEntry) {
  return (
    a.number === b.number &&
    a.failed === b.failed &&
    a.testing === b.testing &&
    a.updatedAt === b.updatedAt
  );
}

/**
 * 组和内置节点（DIRECT/REJECT…）不进延迟表：延迟排序按类型把它们排在最前，
 * 「隐藏不可用节点」也不该因为一个组自己测出 0 就把整组藏掉。判据同
 * retrieveGroupNamesFrom 挑 proxyNames 的那条。
 */
function historyDelayOf(proxy: ProxyItem | undefined): number | undefined {
  if (!proxy || proxy.all || isNonProxyType(proxy.type)) return undefined;
  const history = proxy.history;
  return history?.[history.length - 1]?.delay;
}

/**
 * 展示用的延迟表 = 查询数据里 history 的末条，叠上比这批数据更新的测速结果。
 * 「后端数据一到就盖掉本地测速结果」是旧实现每次 fetch 都做的事，这里用时间戳表达。
 * 逐项复用上一轮的对象，否则批量测速每 100ms 换一次表，几百个 Proxy 的 memo 全部失效。
 */
export function mergeDelayMapping(
  prev: DelayMapping,
  proxies: ProxiesMapping,
  patches: DelayMapping,
  dataUpdatedAt: number,
): DelayMapping {
  const next: DelayMapping = {};
  const names = new Set([...Object.keys(proxies), ...Object.keys(patches)]);
  for (const name of names) {
    const patch = patches[name];
    let entry: DelayEntry | undefined;
    if (patch && (patch.updatedAt ?? 0) > dataUpdatedAt) {
      entry = patch;
    } else {
      const delay = historyDelayOf(proxies[name]);
      entry = typeof delay === 'number' ? { number: delay } : patch;
    }
    if (!entry) continue;
    const prevEntry = prev[name];
    next[name] = prevEntry && sameDelayEntry(prevEntry, entry) ? prevEntry : entry;
  }
  return next;
}

/** 代理页用到的那部分 app 偏好，来自 pages/ProxiesPage 的 createSelector */
export type ProxiesAppConfig = {
  proxySortBy: string;
  hideUnavailableProxies: boolean;
  proxiesLayout: string;
  proxyGroupByProvider: boolean;
  latencyTestUrl: string;
  latencyTestTimeout: number;
  latencyTestExpectedStatus: string;
  providerHealthcheckTimeout: number;
  proxyNameLines: number;
  proxyCardMinWidth: number;
};

/** 节点卡片最小宽度的可选档位（px），0 = 自动 */
export const PROXY_CARD_MIN_WIDTH_PRESETS = [0, 120, 150, 180, 220];

/** 带超时跑一段异步逻辑，signal 交给调用方传给 fetch */
export async function withTimeout(ms: number, fn: (signal: AbortSignal) => Promise<void>) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    await fn(controller.signal);
  } finally {
    clearTimeout(timer);
  }
}
