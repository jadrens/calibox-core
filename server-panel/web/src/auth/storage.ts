const PREFIX = 'calibox.server-panel';
const PUBLIC_HOST_KEY = `${PREFIX}.public-host`;
const LOCALE_KEY = `${PREFIX}.locale`;
const THEME_KEY = `${PREFIX}.theme`;

export type Locale = 'zh' | 'en';
export type ThemeMode = 'light' | 'dark';

export function loadPublicHost(): string {
  try {
    return localStorage.getItem(PUBLIC_HOST_KEY)?.trim() ?? '';
  } catch {
    return '';
  }
}

export function savePublicHost(host: string): string {
  const clean = host.trim();
  try {
    if (clean) {
      localStorage.setItem(PUBLIC_HOST_KEY, clean);
    } else {
      localStorage.removeItem(PUBLIC_HOST_KEY);
    }
  } catch {}
  return clean;
}

export function loadLocale(): Locale {
  try {
    const saved = localStorage.getItem(LOCALE_KEY);
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {}
  if (typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('zh')) {
    return 'zh';
  }
  return 'en';
}

export function saveLocale(locale: Locale): void {
  try {
    localStorage.setItem(LOCALE_KEY, locale);
  } catch {}
}

export function loadTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {}
  if (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: dark)').matches
  ) {
    return 'dark';
  }
  return 'light';
}

export function saveTheme(theme: ThemeMode): void {
  try {
    localStorage.setItem(THEME_KEY, theme);
  } catch {}
}
