import type { IconType } from 'react-icons';
import {
  LuArrowRight,
  LuBan,
  LuCornerDownRight,
  LuLock,
  LuPlug,
  LuRocket,
  LuServer,
  LuShield,
  LuShieldCheck,
  LuTerminal,
  LuZap,
} from 'react-icons/lu';
import { MdBalance, MdLink, MdOutlineShield, MdOutlineTouchApp, MdSpeed } from 'react-icons/md';

// mihomo / calibox-core GET /proxies 里的 type，组类型和协议类型共用一张表
export const PROXY_TYPE_ICONS: Record<string, IconType> = {
  Selector: MdOutlineTouchApp,
  URLTest: MdSpeed,
  Fallback: MdOutlineShield,
  LoadBalance: MdBalance,
  Relay: MdLink,
  Direct: LuArrowRight,
  direct: LuArrowRight,
  Reject: LuBan,
  reject: LuBan,
  RejectDrop: LuBan,
  Pass: LuCornerDownRight,
  Compatible: LuCornerDownRight,
  Dns: LuServer,
  Shadowsocks: LuLock,
  ss: LuLock,
  ss2022: LuLock,
  ShadowsocksR: LuLock,
  ssr: LuLock,
  Snell: LuLock,
  AnyTLS: LuLock,
  Sudoku: LuLock,
  Mieru: LuLock,
  Vmess: LuZap,
  VMess: LuZap,
  Vless: LuZap,
  VLESS: LuZap,
  Trojan: LuShield,
  Hysteria: LuRocket,
  Hysteria2: LuRocket,
  hy2: LuRocket,
  Tuic: LuRocket,
  WireGuard: LuShieldCheck,
  Socks5: LuPlug,
  socks5: LuPlug,
  Http: LuPlug,
  http: LuPlug,
  Https: LuPlug,
  https: LuPlug,
  Ssh: LuTerminal,
  ssh: LuTerminal,
};

const PROXY_TYPE_ALIASES: Record<string, string> = {
  select: 'selector',
  'url-test': 'urltest',
  'load-balance': 'loadbalance',
  'reject-drop': 'rejectdrop',
  block: 'reject',
  ss: 'shadowsocks',
  ss2022: 'shadowsocks',
  'shadowsocks-2022': 'shadowsocks',
  shadowsocks2022: 'shadowsocks',
  ssr: 'shadowsocksr',
  'any-tls': 'anytls',
  tsudoku: 'sudoku',
  hy: 'hysteria',
  hy1: 'hysteria',
  hy2: 'hysteria2',
  wg: 'wireguard',
  socks: 'socks5',
  'socks5-tls': 'socks5',
};

const PROXY_TYPE_ICONS_BY_LOWER: Record<string, IconType> = Object.fromEntries(
  Object.entries(PROXY_TYPE_ICONS).map(([key, icon]) => [key.toLowerCase(), icon]),
);

export function getProxyTypeIcon(type?: string): IconType | undefined {
  if (!type) return undefined;
  const key = type.trim().toLowerCase();
  return PROXY_TYPE_ICONS_BY_LOWER[key] ?? PROXY_TYPE_ICONS_BY_LOWER[PROXY_TYPE_ALIASES[key]];
}
