import { DispatchFn, GetStateFn, State, StateApp } from '~/store/types';
import type { ClashAPIConfig } from '~/types';

import { DEFAULT_LATENCY_TEST_URL, PROVIDER_HEALTHCHECK_TIMEOUT } from '../misc/constants';
import { LANGS, LangSetting, setLanguage } from '../misc/i18n';
import { loadState, saveState } from '../misc/storage';
import { debounce, trimTrailingSlash } from '../misc/utils';

export const getClashAPIConfig = (s: State) => {
  const idx = s.app.selectedClashAPIConfigIndex;
  return s.app.clashAPIConfigs[idx];
};
export const getSelectedClashAPIConfigIndex = (s: State) => s.app.selectedClashAPIConfigIndex;
export const getClashAPIConfigs = (s: State) => s.app.clashAPIConfigs;
export const getTheme = (s: State) => s.app.theme;
export const getAccent = (s: State) => s.app.accent;
export const getLang = (s: State) => s.app.lang ?? 'auto';
export const getLatencyTestUrl = (s: State) => s.app.latencyTestUrl;
export const getLatencyTestTimeout = (s: State) => s.app.latencyTestTimeout;
export const getLatencyTestExpectedStatus = (s: State) => s.app.latencyTestExpectedStatus;
export const getProviderHealthcheckTimeout = (s: State) => s.app.providerHealthcheckTimeout;
export const getCollapsibleIsOpen = (s: State) => s.app.collapsibleIsOpen;
export const getProxySortBy = (s: State) => s.app.proxySortBy;
export const getHideUnavailableProxies = (s: State) => s.app.hideUnavailableProxies;
export const getLogStreamingPaused = (s: State) => s.app.logStreamingPaused;
export const getProxiesLayout = (s: State) => s.app.proxiesLayout;
export const getProxyGroupByProvider = (s: State) => s.app.proxyGroupByProvider;
export const getProxyNameLines = (s: State) => s.app.proxyNameLines;
export const getProxyCardMinWidth = (s: State) => s.app.proxyCardMinWidth;

const saveStateDebounced = debounce(saveState, 600);

function findClashAPIConfigIndex(getState: GetStateFn, { baseURL, secret }: ClashAPIConfig) {
  const arr = getClashAPIConfigs(getState());
  for (let i = 0; i < arr.length; i++) {
    const x = arr[i];
    if (x.baseURL === baseURL && x.secret === secret) return i;
  }
}

export function addClashAPIConfig({ baseURL, secret }: ClashAPIConfig) {
  return async (dispatch: DispatchFn, getState: GetStateFn) => {
    const idx = findClashAPIConfigIndex(getState, { baseURL, secret });
    // already exists
    if (idx !== undefined) return;

    const clashAPIConfig = { baseURL, secret, addedAt: Date.now() };
    dispatch('addClashAPIConfig', (s) => {
      s.app.clashAPIConfigs.push(clashAPIConfig);
    });
    // side effect
    saveState(getState().app);
  };
}

export function removeClashAPIConfig({ baseURL, secret }: ClashAPIConfig) {
  return async (dispatch: DispatchFn, getState: GetStateFn) => {
    const idx = findClashAPIConfigIndex(getState, { baseURL, secret });
    if (idx === undefined) return;
    dispatch('removeClashAPIConfig', (s) => {
      s.app.clashAPIConfigs.splice(idx, 1);
      // 删掉的是选中项前面的条目时，选中项会左移一位，索引得跟着挪
      if (s.app.selectedClashAPIConfigIndex > idx) {
        s.app.selectedClashAPIConfigIndex -= 1;
      }
    });
    // side effect
    saveState(getState().app);
  };
}

export function selectClashAPIConfig({ baseURL, secret }: ClashAPIConfig) {
  return async (dispatch: DispatchFn, getState: GetStateFn) => {
    const idx = findClashAPIConfigIndex(getState, { baseURL, secret });
    if (idx === undefined) return;
    const curr = getSelectedClashAPIConfigIndex(getState());
    if (curr !== idx) {
      dispatch('selectClashAPIConfig', (s) => {
        s.app.selectedClashAPIConfigIndex = idx;
      });
    }
    // side effect
    saveState(getState().app);

    // manual clean up is too complex
    // we just reload the app
    try {
      window.location.reload();
    } catch (err) {
      // ignore
    }
  };
}

/**
 * 就地修改一条已保存的后端。改的是当前选中的那条时整页 reload —— 和
 * selectClashAPIConfig 同理由：地址或密钥变了，在途的请求和 WebSocket
 * 还连着旧后端，手动清理这些状态太复杂。
 */
export function updateClashAPIConfig(prev: ClashAPIConfig, next: ClashAPIConfig) {
  return async (dispatch: DispatchFn, getState: GetStateFn) => {
    const idx = findClashAPIConfigIndex(getState, prev);
    if (idx === undefined) return;

    const wasSelected = getSelectedClashAPIConfigIndex(getState()) === idx;
    const duplicateIdx = findClashAPIConfigIndex(getState, next);

    if (duplicateIdx !== undefined) {
      // 改回了原样，什么都不用做
      if (duplicateIdx === idx) return;
      // 改成了另一条已存在的配置，去重：删掉正在编辑的这条，选中留下的那条
      dispatch('mergeClashAPIConfig', (s) => {
        s.app.clashAPIConfigs.splice(idx, 1);
        const survivor = duplicateIdx > idx ? duplicateIdx - 1 : duplicateIdx;
        if (wasSelected) {
          s.app.selectedClashAPIConfigIndex = survivor;
        } else if (s.app.selectedClashAPIConfigIndex > idx) {
          s.app.selectedClashAPIConfigIndex -= 1;
        }
      });
    } else {
      dispatch('appUpdateClashAPIConfig', (s) => {
        s.app.clashAPIConfigs[idx] = {
          baseURL: next.baseURL,
          secret: next.secret,
          addedAt: s.app.clashAPIConfigs[idx].addedAt,
        };
      });
    }

    // side effect
    saveState(getState().app);

    if (!wasSelected) return;
    try {
      window.location.reload();
    } catch (err) {
      // ignore
    }
  };
}

const rootEl = document.documentElement;
export const THEMES = ['auto', 'light', 'dark', 'black'] as const;
export type ThemeType = (typeof THEMES)[number];

// color 是色板上显示的种子色（浅色主题的 primary）
export const ACCENTS = [
  { name: 'calibox', color: '#855b50' },
  { name: 'blue', color: '#0b57d0' },
  { name: 'purple', color: '#6750a4' },
  { name: 'green', color: '#146c2e' },
  { name: 'teal', color: '#006a6a' },
  { name: 'orange', color: '#8b5000' },
  { name: 'pink', color: '#984061' },
] as const;

const DEFAULT_ACCENT = 'calibox';

const isTheme = (v: string): v is ThemeType => (THEMES as readonly string[]).includes(v);
const isAccent = (v: string) => ACCENTS.some((a) => a.name === v);
const isLang = (v: string): v is LangSetting => (LANGS as readonly string[]).includes(v);

function setTheme(theme: string) {
  rootEl.setAttribute('data-theme', isTheme(theme) ? theme : 'light');
}

function setAccent(accent: string) {
  rootEl.setAttribute('data-accent', isAccent(accent) ? accent : DEFAULT_ACCENT);
}

/** 换配色时整页交叉淡化；浏览器不支持或用户要求减弱动效时直接切 */
function withViewTransition(update: () => void) {
  if (
    typeof document.startViewTransition !== 'function' ||
    matchMedia('(prefers-reduced-motion: reduce)').matches
  ) {
    update();
    return;
  }
  document.startViewTransition(update);
}

export function switchTheme(nextTheme = 'auto') {
  return (dispatch: DispatchFn, getState: GetStateFn) => {
    const currentTheme = getTheme(getState());
    if (currentTheme === nextTheme) return;
    // side effect
    withViewTransition(() => setTheme(nextTheme));
    dispatch('storeSwitchTheme', (s) => {
      s.app.theme = nextTheme;
    });
    // side effect
    saveState(getState().app);
  };
}

export function switchAccent(nextAccent: string = DEFAULT_ACCENT) {
  return (dispatch: DispatchFn, getState: GetStateFn) => {
    if (getAccent(getState()) === nextAccent) return;
    // side effect
    withViewTransition(() => setAccent(nextAccent));
    dispatch('storeSwitchAccent', (s) => {
      s.app.accent = nextAccent;
    });
    // side effect
    saveState(getState().app);
  };
}

export function switchLang(nextLang = 'auto') {
  return (dispatch: DispatchFn, getState: GetStateFn) => {
    const normalized = isLang(nextLang) ? nextLang : 'auto';
    if (getLang(getState()) === normalized) return;
    setLanguage(normalized);
    dispatch('storeSwitchLang', (s) => {
      s.app.lang = normalized;
    });
    saveState(getState().app);
  };
}

export function updateAppConfig<K extends keyof StateApp>(name: K, value: StateApp[K]) {
  return (dispatch: DispatchFn, getState: GetStateFn) => {
    dispatch('appUpdateAppConfig', (s) => {
      s.app[name] = value;
    });
    // side effect
    saveState(getState().app);
  };
}

export function updateCollapsibleIsOpen(prefix: string, name: string, v: boolean) {
  return (dispatch: DispatchFn, getState: GetStateFn) => {
    dispatch('updateCollapsibleIsOpen', (s: State) => {
      s.app.collapsibleIsOpen[`${prefix}:${name}`] = v;
    });
    // side effect
    saveStateDebounced(getState().app);
  };
}

/** 一次性展开/收起多个分组（代理页的「全部收起 / 全部展开」），keys 形如 `prefix:name` */
export function updateCollapsibleIsOpenBulk(keys: string[], v: boolean) {
  return (dispatch: DispatchFn, getState: GetStateFn) => {
    dispatch('updateCollapsibleIsOpenBulk', (s: State) => {
      for (const key of keys) {
        s.app.collapsibleIsOpen[key] = v;
      }
    });
    // side effect
    saveStateDebounced(getState().app);
  };
}

const defaultClashAPIConfig = {
  baseURL: document.getElementById('app')?.getAttribute('data-base-url') ?? 'http://127.0.0.1:9090',
  secret: '',
  addedAt: 0,
};
// type Theme = 'light' | 'dark';
const defaultState: StateApp = {
  selectedClashAPIConfigIndex: 0,
  clashAPIConfigs: [defaultClashAPIConfig],

  latencyTestUrl: DEFAULT_LATENCY_TEST_URL,
  latencyTestTimeout: 5000,
  latencyTestExpectedStatus: '',
  providerHealthcheckTimeout: PROVIDER_HEALTHCHECK_TIMEOUT,
  theme: 'auto',
  accent: DEFAULT_ACCENT,
  accentMigrated: true,
  lang: 'auto',

  // type { [string]: boolean }
  collapsibleIsOpen: {},
  // how proxies are sorted in a group or provider
  proxySortBy: 'Natural',
  hideUnavailableProxies: false,
  logStreamingPaused: false,
  proxiesLayout: 'double',
  proxyGroupByProvider: false,
  proxyNameLines: 1,
  proxyCardMinWidth: 0,
};

export function parseConfigQueryString(search = window.location.search): Record<string, string> {
  const collector: Record<string, string> = {};
  if (typeof search !== 'string' || search === '' || search === '?') return collector;
  try {
    const params = new URLSearchParams(search);
    params.forEach((value, key) => {
      if (key !== '') {
        collector[key] = value;
      }
    });
  } catch {
    // ignore malformed query strings
  }
  return collector;
}

const backendQueryKeys = ['hostname', 'port', 'secret'];

/**
 * 后端相关的 URL 参数只在本次加载生效一次，用完就从地址栏抹掉。
 * 切换后端是靠整页 reload 实现的（见 selectClashAPIConfig），参数留在地址栏
 * 会让每次 reload 都把刚选中的后端改写回参数指定的地址。
 */
function consumeBackendQueryString() {
  try {
    const url = new URL(window.location.href);
    for (const key of backendQueryKeys) url.searchParams.delete(key);
    window.history.replaceState(null, '', url.href);
  } catch (err) {
    // ignore
  }
}

/**
 * 把 URL 参数指定的后端选中：已存在就选它，不存在就新增一条。
 * 不能就地改写当前选中的那条 —— 那会把用户存下来的后端地址覆盖掉。
 */
function applyBackendQueryString(s: StateApp, query: Record<string, string>, isFirstRun: boolean) {
  const curr = s.clashAPIConfigs[s.selectedClashAPIConfigIndex] ?? defaultClashAPIConfig;

  let url: URL;
  try {
    url = new URL(curr.baseURL);
  } catch (err) {
    url = new URL(defaultClashAPIConfig.baseURL);
  }

  if (query.hostname) {
    if (query.hostname.indexOf('http') === 0) {
      url.href = query.hostname;
    } else {
      url.hostname = query.hostname;
    }
  }
  if (query.port) {
    url.port = query.port;
  }

  // url.href is a stringifier and it appends a trailing slash
  // that is not we want
  const baseURL = trimTrailingSlash(url.href);
  // 没给 secret 时只有地址没变才沿用当前的，别把 A 后端的密钥带到 B 后端上
  const secret = query.secret ?? (baseURL === curr.baseURL ? curr.secret : '');

  // 首次访问时列表里只有一条占位的默认后端，直接顶掉，不要留个连不上的空壳
  if (isFirstRun) {
    s.clashAPIConfigs = [{ baseURL, secret, addedAt: Date.now() }];
    s.selectedClashAPIConfigIndex = 0;
  } else {
    const idx = s.clashAPIConfigs.findIndex((x) => x.baseURL === baseURL && x.secret === secret);
    if (idx >= 0) {
      s.selectedClashAPIConfigIndex = idx;
    } else {
      s.clashAPIConfigs.push({ baseURL, secret, addedAt: Date.now() });
      s.selectedClashAPIConfigIndex = s.clashAPIConfigs.length - 1;
    }
  }

  saveState(s);
  consumeBackendQueryString();
}

export function initialState() {
  const persisted = loadState();
  if (persisted && typeof persisted === 'object') {
    delete (persisted as Record<string, unknown>).autoCloseOldConns;
  }
  const s: StateApp = { ...defaultState, ...persisted };
  // 以前默认是蓝色，而且每次保存都会写进存储，分不清是不是用户选的：旧数据里的蓝色换一次新默认值，
  // 之后再选蓝色会连同 accentMigrated 一起存下，不再改动
  if (persisted && !persisted.accentMigrated && s.accent === 'blue') {
    s.accent = DEFAULT_ACCENT;
  }
  const query = parseConfigQueryString();

  if (backendQueryKeys.some((key) => query[key])) {
    applyBackendQueryString(s, query, !persisted);
  }

  if (query.theme && isTheme(query.theme)) {
    s.theme = query.theme;
  }
  if (query.accent && isAccent(query.accent)) {
    s.accent = query.accent;
  }
  if (query.lang && isLang(query.lang)) {
    s.lang = query.lang;
  }
  if (query.title) {
    document.title = query.title;
  }
  // set initial theme & language
  setTheme(s.theme);
  setAccent(s.accent);
  setLanguage(s.lang);
  return s;
}
