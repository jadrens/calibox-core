import { t } from '~/misc/i18n';

export type SelectOption = [string, string];

export type PortFieldKey =
  | 'port'
  | 'socks-port'
  | 'mixed-port'
  | 'redir-port'
  | 'tproxy-port'
  | 'mitm-port';

export type PortField = {
  key: PortFieldKey;
  label: string;
};

export const PORT_FIELDS: PortField[] = [
  { key: 'mixed-port', label: 'Mixed Port' },
  { key: 'port', label: 'HTTP Port' },
  { key: 'socks-port', label: 'SOCKS5 Port' },
  { key: 'redir-port', label: 'Redir Port' },
  { key: 'tproxy-port', label: 'TProxy Port' },
  { key: 'mitm-port', label: 'MITM Port' },
];

export const LOG_LEVEL_OPTIONS: SelectOption[] = [
  ['debug', 'Debug'],
  ['info', 'Info'],
  ['warning', 'Warning'],
  ['error', 'Error'],
  ['silent', 'Silent'],
];

export const MODE_OPTIONS: SelectOption[] = [
  ['rule', 'Rule'],
  ['global', 'Global'],
  ['direct', 'Direct'],
];

export const FIND_PROCESS_OPTIONS: SelectOption[] = [
  ['on-demand', 'On Demand'],
  ['always', 'Always'],
  ['off', 'Off'],
];

export const DNS_MODE_OPTIONS: SelectOption[] = [
  ['fake-ip', 'Fake-IP'],
  ['normal', 'Normal'],
];

export const DNS_PREFER_OPTIONS: SelectOption[] = [
  ['default', 'Default'],
  ['ipv4', 'IPv4'],
  ['ipv6', 'IPv6'],
];

export const DNS_CACHE_ALGO_OPTIONS: SelectOption[] = [
  ['lru', 'LRU'],
  ['lfu', 'LFU'],
  ['fifo', 'FIFO'],
  ['reject', 'Reject'],
];

export const DNS_FAKEIP_MODE_OPTIONS: SelectOption[] = [
  ['random', 'Random'],
  ['sequential', 'Sequential'],
];

export const TUN_STACK_OPTIONS: SelectOption[] = [
  ['mixed', 'Mixed'],
  ['system', 'System'],
  ['smoltcp', 'Smoltcp'],
];

export const TUN_FORWARD_ICMP_PRESETS: SelectOption[] = [
  ['blackhole', 'Blackhole'],
  ['local', 'Local'],
  ['direct', 'Direct'],
];

export function parseListInput(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export const DNS_RECORD_TYPES: SelectOption[] = [
  ['A', 'A'],
  ['AAAA', 'AAAA'],
  ['CNAME', 'CNAME'],
  ['HTTPS', 'HTTPS'],
  ['TXT', 'TXT'],
  ['MX', 'MX'],
  ['SRV', 'SRV'],
];

const DNS_RCODE_LABELS: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

const DNS_TYPE_LABELS: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  64: 'SVCB',
  65: 'HTTPS',
  257: 'CAA',
};

export function formatDnsRcode(status: number): string {
  return DNS_RCODE_LABELS[status] ?? `RCODE(${status})`;
}

export function formatDnsType(type: number): string {
  return DNS_TYPE_LABELS[type] ?? `TYPE${type}`;
}

export function getBackendContent(version: { version?: string } | undefined) {
  if (version?.version?.toLowerCase().includes('calibox')) {
    return 'calibox-core · ';
  }
  return '';
}

const OVERRIDE_KEY_I18N: Record<string, string> = {
  mode: 'mode',
  'log-level': 'log_level',
  'find-process': 'find_process',
  sniffing: 'tls_sniffing',
  'unified-delay': 'unified_delay',
  'allow-lan': 'allow_lan',
  'stats.persist': 'stats_persist',
  'stats.history': 'stats_history',
  'stats.connections': 'stats_connections',
  'stats.apps': 'stats_apps',
  'stats.users': 'stats_users',
  'tun.enable': 'tun_mode',
  'tun.stack': 'tun_stack',
  'tun.mtu': 'tun_mtu',
  'tun.forward-icmp': 'tun_forward_icmp',
  'tun.auto-route': 'tun_auto_route',
  'tun.auto-redirect': 'tun_auto_redirect',
  'tun.strict-route': 'tun_strict_route',
  'tun.endpoint-independent-nat': 'tun_fullcone',
  'dns.enable': 'dns_server_enable',
  'dns.dns-hijack': 'dns_hijack',
  'dns.ipv6': 'IPv6',
  'dns.mode': 'mode',
  'dns.prefer': 'dns_prefer',
  'dns.cache.algorithm': 'dns_cache_algo',
  'dns.ns': 'dns_nameservers',
  'dns.base-ns': 'dns_base_ns',
  'dns.proxy-ns': 'dns_proxy_ns',
  'dns.fake-ip.ipv4-range': 'dns_fakeip_v4',
  'dns.fake-ip.ipv6-range': 'dns_fakeip_v6',
  'dns.fake-ip.mode': 'dns_fakeip_mode',
};

export function formatOverrideKeyLabel(key: string): string {
  const i18nKey = OVERRIDE_KEY_I18N[key];
  if (!i18nKey) return key;
  return i18nKey === 'IPv6' ? 'DNS IPv6' : t(i18nKey);
}

export function formatOverrideCategory(category: string): string {
  switch (category) {
    case 'general':
      return t('persist_cat_general');
    case 'stats':
      return t('persist_cat_stats');
    case 'tun':
      return t('persist_cat_tun');
    case 'dns':
      return t('persist_cat_dns');
    default:
      return category.toUpperCase();
  }
}

export function formatOverrideValue(val: unknown): string {
  if (val === undefined || val === null) return '—';
  if (typeof val === 'boolean') return val ? t('on') : t('off');
  if (Array.isArray(val)) return val.length > 0 ? val.join(', ') : '[]';
  if (typeof val === 'object') return JSON.stringify(val);
  return String(val);
}

export function formatOverrideTimestamp(epochSeconds: number): string {
  if (!epochSeconds || epochSeconds <= 0) return '';
  try {
    return new Date(epochSeconds * 1000).toLocaleString(undefined, {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return '';
  }
}
