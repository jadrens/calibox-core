import { atom } from 'jotai';

export type FormattedConn = {
  id: string;
  upload: number;
  download: number;
  start: number;
  startTime: number;
  /** 简写代理链：「策略组 -> 末端节点」 */
  chains: string;
  /** 末端出站节点 */
  chainNode: string;
  /** 最外层策略组，单跳时为空 */
  chainGroup: string;
  /** 完整代理链，由外向内每一跳 */
  chainsFull: string;
  /** 原始 chains 快照（叶子在前），用于零分配检测 trans-conn 热迁移后的实时链路变更 */
  rawChains?: readonly string[];
  /** Direct / Proxy / Reject */
  outboundType: string;
  rule: string;
  /** 命中 GeoSite 规则时的站点集合名，用来配图标；其他规则为空 */
  geosite: string;
  destinationPort: string;
  destinationIP: string;
  remoteDestination: string;
  sourceIP: string;
  sourcePort: string;
  source: string;
  host: string;
  sniffHost: string;
  type: string;
  network: string;
  process?: string;
  downloadSpeedCurr: number;
  uploadSpeedCurr: number;
};

// 当前活跃连接
export const connectionsState = atom<FormattedConn[]>([]);

// 已关闭连接
export const closedConnectionsState = atom<FormattedConn[]>([]);

// 连接刷新暂停状态
export const isRefreshPausedState = atom<boolean>(false);

// 核心启动以来的累计流量，由 /connections 的 WebSocket 消息直接给出
export const connectionsTotalState = atom<{ download: number; upload: number }>({
  download: 0,
  upload: 0,
});

// 最大已关闭连接数量限制
export const MAX_CLOSED_CONNECTIONS = 100;

// 当前连接流绑定的后端标识，用于跨后端切换时隔离快照，避免旧后端连接被误判为已关闭
export const connectionsBackendKeyAtom = atom<string | null>(null);
