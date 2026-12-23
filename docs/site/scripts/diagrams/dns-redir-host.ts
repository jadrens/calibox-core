import { flow } from "./_flow";
import { section, type Diagram } from "./lib";

const dnsRedirHost: Diagram = {
  name: "dns-redir-host",
  label: { zh: "redir-host 工作流程", en: "How redir-host works" },
  width: 790,
  draw(c) {
    section(c, 0, 14, c.width, { zh: "1. 应用查询域名", en: "1. The app looks up a domain" }, "blue");
    section(c, 0, 672, c.width, { zh: "2. 应用发起连接", en: "2. The app connects" }, "green");
    flow(
      c,
      {
        ask: { x: 340, y: 52, w: 210, text: { zh: "应用查询域名", en: "App asks for a domain" }, tone: "blue" },
        check: { x: 340, y: 128, w: 180, text: { zh: "检查 hosts", en: "Check hosts" } },
        pick: {
          x: 340,
          y: 226,
          w: 270,
          text: { zh: "由 dns-route 选择出站", en: "dns-route picks the outbound" },
          sub: { zh: "默认与该域名的 route 结果相同", en: "by default, the one route uses" },
        },
        ns: {
          x: 228,
          y: 340,
          w: 250,
          text: { zh: "查询 ns", en: "Query ns" },
          sub: { zh: "经由该代理，或直接发出", en: "through that proxy, or directly" },
          tone: "amber",
        },
        none: {
          x: 585,
          y: 340,
          w: 200,
          text: { zh: "返回 NXDOMAIN", en: "Answer NXDOMAIN" },
          sub: { zh: "不查询 ns", en: "ns is not asked" },
          tone: "red",
        },
        filter: { x: 228, y: 436, w: 250, text: { zh: "由 dns-filter 检查应答", en: "dns-filter checks the answer" } },
        none_valid: {
          x: 570,
          y: 530,
          w: 215,
          text: { zh: "返回 NXDOMAIN", en: "Answer NXDOMAIN" },
          sub: { zh: "或规则中指定的响应码", en: "or the code set in the rule" },
          tone: "red",
        },
        drop: {
          x: 570,
          y: 436,
          w: 215,
          text: { zh: "丢弃应答", en: "Drop the answer" },
          sub: { zh: "race 等待，fallback 询问下一个", en: "race waits, fallback asks next" },
          tone: "red",
        },
        remember: {
          x: 228,
          y: 592,
          w: 250,
          text: { zh: "应用得到真实 IP", en: "App gets the real IP" },
          sub: { zh: "内核记住该 IP 对应的域名", en: "the core remembers its domain" },
          tone: "violet",
        },
        find: {
          x: 228,
          y: 722,
          w: 250,
          text: { zh: "查找该 IP 对应的域名", en: "Find the domain of the IP" },
          tone: "violet",
        },
        route: {
          x: 380,
          y: 816,
          w: 220,
          text: { zh: "匹配 route", en: "Match route" },
          sub: { zh: "同时使用域名和真实 IP", en: "by domain and real IP" },
          tone: "green",
        },
        send_ip: {
          x: 76,
          y: 1040,
          w: 136,
          text: { zh: "发送 IP", en: "Send the IP" },
          sub: { zh: "代理连接该 IP", en: "proxy dials the IP" },
          tone: "blue",
        },
        send_domain: {
          x: 226,
          y: 1040,
          w: 136,
          text: { zh: "发送域名", en: "Send the domain" },
          sub: { zh: "由代理解析", en: "proxy looks it up" },
          tone: "blue",
        },
        proxy: {
          x: 120,
          y: 930,
          w: 220,
          text: { zh: "检查 proxy-relookup", en: "Check proxy-relookup" },
          sub: { zh: "决定代理收到什么", en: "what should the proxy get?" },
          tone: "blue",
        },
        connect: { x: 380, y: 930, w: 220, text: { zh: "直接连接真实 IP", en: "Connect to the real IP" }, tone: "green" },
        close: { x: 645, y: 930, w: 180, text: { zh: "关闭连接", en: "Close the connection" }, tone: "red" },
      },
      [
        { from: "ask", to: "check" },
        { from: "check", to: "pick", label: { zh: "未命中", en: "Not found" } },
        { from: "check", to: "remember", out: "right", in: "right", lane: 712, at: 0.3, label: { zh: "命中 hosts", en: "In hosts" } },
        { from: "pick", to: "ns", label: { zh: "代理或 DIRECT", en: "Proxy or DIRECT" }, outShift: -50 },
        { from: "pick", to: "none", label: "REJECT", outShift: 70 },
        { from: "ns", to: "filter" },
        { from: "filter", to: "drop", out: "right", in: "left", label: { zh: "无效", en: "Invalid" } },
        { from: "drop", to: "none_valid", label: { zh: "全部无效", en: "All invalid" } },
        { from: "drop", to: "ns", out: "top", in: "right", outShift: -80 },
        { from: "filter", to: "remember", label: { zh: "有效", en: "Valid" } },
        // Every answer goes back to the app.
        { from: "remember", to: "ask", out: "left", in: "left", via: [[40, 592], [40, 52]], label: { zh: "应答", en: "Answer" }, labelAt: [130, 52] },
        { from: "none", to: "ask", out: "right", in: "right", via: [[768, 340], [768, 52]], label: { zh: "应答", en: "Answer" }, labelAt: [600, 52] },
        { from: "none_valid", to: "ask", out: "right", in: "right", via: [[768, 530], [768, 52]] },
        { from: "remember", to: "find" },
        { from: "find", to: "route" },
        { from: "proxy", to: "send_ip", outShift: -50, label: "false" },
        { from: "proxy", to: "send_domain", outShift: 50, label: "true" },
        { from: "route", to: "proxy", label: { zh: "代理", en: "Proxy" }, outShift: -60 },
        { from: "route", to: "connect", label: "DIRECT" },
        { from: "route", to: "close", label: "REJECT", outShift: 60 },
      ],
    );
    return 1069;
  },
};

export default dnsRedirHost;
