import { flow } from "./_flow";
import type { Diagram } from "./lib";

const entry: Diagram = {
  name: "packet-entry",
  label: { zh: "流量怎样进入核心", en: "How traffic enters the core" },
  width: 760,
  draw(c) {
    flow(
      c,
      {
        proxy: { x: 125, y: 28, w: 220, tone: "blue", text: { zh: "代理入站", en: "Proxy inbounds" }, sub: { zh: "SOCKS5、HTTP、SS、VLESS…", en: "SOCKS5, HTTP, SS, VLESS…" } },
        tproxy: { x: 380, y: 28, w: 220, tone: "blue", text: "tproxy / auto-redirect", sub: { zh: "由 Linux 防火墙转来", en: "from the Linux firewall" } },
        tun: { x: 635, y: 28, w: 220, tone: "blue", text: { zh: "TUN 网卡", en: "TUN device" }, sub: { zh: "收到的是 IP 数据包", en: "receives IP packets" } },
        unwrap: { x: 125, y: 130, w: 220, text: { zh: "验证用户，解密", en: "Check the user, decrypt" }, sub: { zh: "从协议中读出目标地址", en: "then read the destination" } },
        orig: { x: 380, y: 130, w: 220, text: { zh: "取得原来的目标地址", en: "Get the original destination" } },
        stack: { x: 635, y: 130, w: 220, text: { zh: "网络栈", en: "Network stack" }, sub: { zh: "把数据包还原成连接", en: "turns packets into connections" } },
        flow: { x: 253, y: 238, w: 330, tone: "violet", text: { zh: "TCP 连接或 UDP 会话", en: "TCP connection or UDP session" }, sub: { zh: "来源、目标、入站、用户", en: "source, destination, inbound, user" } },
        ping: { x: 635, y: 238, w: 220, text: "ICMP ping", sub: "forward-icmp" },
        dns: { x: 125, y: 350, w: 220, tone: "amber", text: { zh: "DNS 模块", en: "DNS" }, sub: { zh: "见「DNS 查询」", en: "see “DNS queries”" } },
        engine: { x: 380, y: 350, w: 220, tone: "green", text: { zh: "引擎", en: "Engine" }, sub: { zh: "见「连接」", en: "see “Connections”" } },
        reply: { x: 635, y: 350, w: 220, tone: "neutral", text: { zh: "丢弃或应答", en: "Drop or answer" }, sub: "blackhole / local" },
      },
      [
        { from: "proxy", to: "unwrap" },
        { from: "tproxy", to: "orig" },
        { from: "tun", to: "stack" },
        { from: "unwrap", to: "flow", inShift: -90 },
        { from: "orig", to: "flow", inShift: 60 },
        { from: "stack", to: "flow", in: "right", out: "bottom", outShift: -70, via: [[565, 192], [490, 192], [490, 238]], label: "TCP / UDP", labelAt: [530, 192] },
        { from: "stack", to: "ping", label: "ICMP" },
        { from: "flow", to: "dns", outShift: -70, label: { zh: "端口 53", en: "port 53" } },
        { from: "flow", to: "engine", outShift: 70, label: { zh: "其他", en: "others" } },
        { from: "ping", to: "reply", outShift: 40, inShift: 40 },
        { from: "ping", to: "engine", outShift: -60, inShift: 60, label: "route" },
      ],
    );
    return 380;
  },
};

export default entry;
