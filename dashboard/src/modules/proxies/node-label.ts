import type { ProxyItem } from '~/store/types';

/** 名称太长、放不进节点卡的传输方式的简称 */
const TRANSPORT_LABELS: Record<string, string> = {
  'adtp-udp': 'Audp',
  'adtp-udp-obfs': 'Aobfs',
  'adtp-udp-quic': 'Aquic',
  'adtp-ftcp': 'AFtcp',
  'adtp-ftcp-tls': 'AFtls',
  'tcp-plug-obfs': 'obfs',
  'ws-plug-v2ray': 'v2ray',
  'tcp-plug-sip003': 'sip003',
  // Tsubasa：传输加 look．FakeTCP 上的两种 look 都是 TLS
  'udp-quic': 'quic',
  faketcp: 'Ftcp',
  'faketcp-tls': 'Ftls',
  'faketcp-quic': 'Ftls',
};

export function formatTransport(transport?: string): string {
  if (!transport) return '';
  return TRANSPORT_LABELS[transport] ?? transport;
}

/** 节点能传输的流量：L3、L4UT 或 L4T。旧内核没有 layer，只显示是否支持 UDP；策略组没有级别 */
export function formatLayer(proxy: ProxyItem): string {
  if (proxy.all) return '';
  if (proxy.layer) return proxy.layer.toUpperCase();
  if (!proxy.udp) return '';
  return proxy.xudp ? 'XUDP' : 'UDP';
}
