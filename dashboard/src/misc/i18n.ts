import { data as en } from '~/i18n/en';
import { data as zh } from '~/i18n/zh';

export const LANGS = ['auto', 'zh', 'en'] as const;
export type LangSetting = (typeof LANGS)[number];
export type ResolvedLang = 'zh' | 'en';

const dicts: Record<ResolvedLang, Record<string, string>> = {
  en,
  zh,
};

function detectBrowserLang(): ResolvedLang {
  if (typeof navigator !== 'undefined') {
    const raw = (navigator.language || navigator.languages?.[0] || '').toLowerCase();
    if (raw.startsWith('zh')) return 'zh';
  }
  return 'en';
}

let activeDict: Record<string, string> = dicts[detectBrowserLang()];
let currentResolved: ResolvedLang = detectBrowserLang();

export function resolveLang(setting?: string): ResolvedLang {
  if (setting === 'zh' || setting === 'en') return setting;
  return detectBrowserLang();
}

export function setLanguage(setting?: string): ResolvedLang {
  const resolved = resolveLang(setting);
  currentResolved = resolved;
  activeDict = dicts[resolved];
  if (typeof document !== 'undefined') {
    document.documentElement.lang = resolved === 'zh' ? 'zh-CN' : 'en';
  }
  return resolved;
}

export function getResolvedLanguage(): ResolvedLang {
  return currentResolved;
}

/**
 * 零 Hook 开销的同步查表函数：代理页上千张节点卡片无需每张订阅 Context，
 * 切换语言时由顶层 AppRouter 订阅 store.app.lang 触发一次树重绘即可。
 */
export function t(key: string, vars?: Record<string, unknown>): string {
  const text = activeDict[key] ?? en[key as keyof typeof en] ?? key;
  if (!vars) return text;
  return text.replace(/{{\s*(\w+)\s*}}/g, (match, name: string) =>
    name in vars ? String(vars[name]) : match,
  );
}
