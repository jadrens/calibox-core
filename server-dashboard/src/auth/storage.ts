const PREFIX = 'calibox.server-dashboard';
const BASE_URL_KEY = `${PREFIX}.base-url`;
const REMEMBER_KEY = `${PREFIX}.remember`;
const SECRET_KEY = `${PREFIX}.secret`;
const PUBLIC_HOST_KEY = `${PREFIX}.public-host`;
const LOCALE_KEY = `${PREFIX}.locale`;
const THEME_KEY = `${PREFIX}.theme`;

export type Locale = 'zh' | 'en';
export type ThemeMode = 'light' | 'dark';

export interface AuthSession {
  baseUrl: string;
  secret: string;
  remember: boolean;
}

export function getDefaultApiBaseUrl(): string {
  if (typeof document !== 'undefined') {
    const attr = document.getElementById('app')?.getAttribute('data-base-url')?.trim();
    if (attr) {
      return normalizeApiBaseUrl(attr);
    }
  }
  if (
    typeof window !== 'undefined' &&
    window.location?.origin &&
    window.location.origin !== 'null'
  ) {
    return normalizeApiBaseUrl(window.location.origin);
  }
  return 'http://127.0.0.1:19090';
}

export function normalizeApiBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return getDefaultApiBaseUrl();
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('API address must start with http:// or https://');
  }
  parsed.username = '';
  parsed.password = '';
  parsed.search = '';
  parsed.hash = '';
  return parsed.toString().replace(/\/+$/, '');
}

export function loadSavedBaseUrl(): string {
  try {
    const saved = localStorage.getItem(BASE_URL_KEY)?.trim();
    if (saved) {
      return normalizeApiBaseUrl(saved);
    }
  } catch {}
  return getDefaultApiBaseUrl();
}

export function loadAuthSession(): AuthSession | null {
  try {
    const baseUrl = loadSavedBaseUrl();
    const sessionSecret = sessionStorage.getItem(SECRET_KEY);
    if (sessionSecret && sessionSecret.trim()) {
      return {
        baseUrl,
        secret: sessionSecret,
        remember: false,
      };
    }
    const remembered = localStorage.getItem(REMEMBER_KEY) === '1';
    const persistentSecret = localStorage.getItem(SECRET_KEY);
    if (remembered && persistentSecret && persistentSecret.trim()) {
      return {
        baseUrl,
        secret: persistentSecret,
        remember: true,
      };
    }
  } catch {}
  return null;
}

export function saveAuthSession(session: AuthSession): AuthSession {
  const normalizedBase = normalizeApiBaseUrl(session.baseUrl);
  const secret = session.secret.trim();
  if (!secret) {
    throw new Error('API secret is required');
  }
  localStorage.setItem(BASE_URL_KEY, normalizedBase);
  if (session.remember) {
    localStorage.setItem(REMEMBER_KEY, '1');
    localStorage.setItem(SECRET_KEY, secret);
    sessionStorage.removeItem(SECRET_KEY);
  } else {
    localStorage.setItem(REMEMBER_KEY, '0');
    localStorage.removeItem(SECRET_KEY);
    sessionStorage.setItem(SECRET_KEY, secret);
  }
  return {
    baseUrl: normalizedBase,
    secret,
    remember: session.remember,
  };
}

export function clearAuthSession(): void {
  try {
    sessionStorage.removeItem(SECRET_KEY);
    localStorage.removeItem(SECRET_KEY);
    localStorage.removeItem(REMEMBER_KEY);
  } catch {}
}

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
