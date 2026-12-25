import { GUTTER, phase } from "./_seq";
import { STEPS_X, steps } from "./_steps";
import type { Canvas, Diagram, L, Tone } from "./lib";

function column(c: Canvas, x: number, y: number, w: number, title: string, rows: { title: L; sub: L }[], tone: Tone) {
  const t = c.p.tones[tone];
  const h = 40 + rows.length * 48;
  c.rect(x, y, w, h, { fill: t.fill, stroke: t.stroke, rx: 7 });
  c.text(x + w / 2, y + 23, title, { size: 13.5, weight: 650, anchor: "middle", fill: t.text });
  rows.forEach((row, i) => {
    const top = y + 34 + i * 48;
    c.line(x + 12, top, x + w - 12, top, { stroke: c.p.line });
    c.text(x + 14, top + 19, row.title, { size: 12.5, weight: 600, maxWidth: w - 28 });
    c.text(x + 14, top + 37, row.sub, { size: 12, fill: c.p.muted, maxWidth: w - 28 });
  });
  return h;
}

const connection: Diagram = {
  name: "packet-connection",
  label: { zh: "一个连接的处理顺序", en: "How a connection is handled" },
  width: 760,
  draw(c) {
    const end = steps(c, 1, [
      {
        title: { zh: "识别", en: "Identify" },
        tone: "blue",
        steps: [
          {
            title: { zh: "检查用户的流量限额", en: "Check the traffic limit of the user" },
            optional: true,
            exit: { title: { zh: "限额已用完", en: "Limit used up" }, sub: { zh: "拒绝", en: "refused" } },
          },
          {
            title: { zh: "是 DNS 查询吗？", en: "Is it a DNS query?" },
            sub: { zh: "端口 53，且开启了 enable-dns-hijack", en: "port 53, with enable-dns-hijack" },
            exit: { title: { zh: "DNS 模块", en: "DNS" }, sub: { zh: "由核心应答", en: "answered by the core" }, tone: "amber" },
          },
          {
            title: { zh: "由 IP 找回域名", en: "Find the domain of the IP" },
            sub: { zh: "Fake-IP，或 DNS 给出过的真实 IP", en: "a Fake-IP, or a real IP from an earlier answer" },
          },
          {
            title: { zh: "提前嗅探", en: "Sniff early" },
            sub: { zh: "仅当必须先知道域名或协议时", en: "only if the domain or protocol is needed first" },
            optional: true,
            exit: { title: { zh: "Fake-IP 找不到域名", en: "Fake-IP without a domain" }, sub: { zh: "拒绝", en: "refused" } },
          },
        ],
      },
      {
        title: { zh: "选择出站", en: "Choose" },
        tone: "violet",
        steps: [
          {
            title: { zh: "从上到下匹配规则", en: "Match the rules from top to bottom" },
            sub: { zh: "第一条匹配的规则决定出站或策略组", en: "the first match names an outbound or a group" },
            aside: { title: { zh: "规则需要时才查询", en: "Only when a rule needs it" }, sub: { zh: "进程、协议、域名的 IP", en: "process, protocol, IP" } },
          },
          {
            title: { zh: "由策略组选出节点", en: "The group picks a node" },
            exit: { title: "REJECT", sub: { zh: "关闭", en: "closed" } },
          },
        ],
      },
    ]);

    const y = end + 40;
    const gap = 16;
    const w = (c.width - GUTTER - gap) / 2;
    const xs = [GUTTER + w / 2, GUTTER + w + gap + w / 2];
    for (const x of xs) {
      c.path(`M${STEPS_X} ${end} V${end + 16} H${x} V${end + 24}`, { stroke: c.p.faint, sw: 1.2 });
      c.line(x, end + 22, x, y - 2, { stroke: c.p.faint, sw: 1.2, arrow: true });
    }
    const h = column(c, GUTTER, y, w, "TCP", [
      { title: { zh: "开始统计", en: "Start counting" }, sub: { zh: "连接出现在面板中", en: "it appears in the dashboard" } },
      { title: { zh: "MITM 与抓包（开启时）", en: "MITM and capture, if on" }, sub: { zh: "命中的域名在这里解密", en: "decrypts the chosen domains" } },
      { title: { zh: "经由 dialer-proxy 连接节点", en: "Connect, through dialer-proxy" }, sub: { zh: "失败则关闭，不改用 DIRECT", en: "a failure closes it, no DIRECT instead" } },
      { title: { zh: "双向转发，直到一方关闭", en: "Forward until one side closes" }, sub: { zh: "普通 DIRECT 由 Linux 内核直接转发", en: "Linux itself forwards plain DIRECT" } },
    ], "green");
    column(c, GUTTER + w + gap, y, w, "UDP", [
      { title: { zh: "经由 dialer-proxy 建立会话", en: "Open a session, through dialer-proxy" }, sub: { zh: "失败则关闭，不改用 DIRECT", en: "a failure closes it, no DIRECT instead" } },
      { title: { zh: "开始统计", en: "Start counting" }, sub: { zh: "连接出现在面板中", en: "it appears in the dashboard" } },
      { title: { zh: "逐个转发数据包", en: "Forward each packet" }, sub: { zh: "QoS → 统计 → 限额 → 节点", en: "QoS → statistics → limit → node" } },
      { title: { zh: "一段时间没有数据包后结束", en: "End after a time without packets" }, sub: "udp-session-idle-secs" },
    ], "green");
    phase(c, y, y + h, { zh: "连接与转发", en: "Connect" }, undefined, "green");
    return y + h + 1;
  },
};

export default connection;
