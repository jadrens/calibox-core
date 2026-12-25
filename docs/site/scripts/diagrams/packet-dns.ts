import { steps } from "./_steps";
import type { Diagram, L } from "./lib";

const reply = (title: L, sub?: L) => ({ title, sub, tone: "green" as const });

const dns: Diagram = {
  name: "packet-dns",
  label: { zh: "一次 DNS 查询的处理顺序", en: "How a DNS query is answered" },
  width: 760,
  draw(c) {
    return steps(c, 1, [
      {
        title: { zh: "本地应答", en: "Local" },
        tone: "blue",
        steps: [
          { title: { zh: "关闭 IPv6 时查询 AAAA？", en: "AAAA, with IPv6 turned off?" }, exit: reply({ zh: "空的应答", en: "Empty answer" }) },
          { title: { zh: "域名在 hosts 中？", en: "Is the name in hosts?" }, exit: reply({ zh: "hosts 中的 IP", en: "IP from hosts" }) },
          {
            title: { zh: "使用 Fake-IP 的域名？", en: "Does the name get a Fake-IP?" },
            sub: { zh: "fake-ip 模式，且不在 fake-ip-filter 中", en: "fake-ip mode, and not in fake-ip-filter" },
            exit: reply("Fake-IP", { zh: "dns-filter 可以先拦截", en: "unless dns-filter blocks it" }),
          },
        ],
      },
      {
        title: { zh: "查询上游", en: "Upstream" },
        tone: "violet",
        steps: [
          {
            title: { zh: "由 dns-route 选择出站", en: "dns-route chooses the outbound" },
            exit: { title: "REJECT", sub: { zh: "应答 NXDOMAIN", en: "answers NXDOMAIN" } },
          },
          { title: { zh: "缓存中有应答？", en: "Is the answer in the cache?" }, exit: reply({ zh: "缓存的应答", en: "Cached answer" }) },
          {
            title: { zh: "经由选出的出站查询 ns", en: "Ask ns through that outbound" },
            sub: { zh: "每个应答都由 dns-filter 检查", en: "dns-filter checks every answer" },
            exit: { title: { zh: "没有可用的应答", en: "No usable answer" }, sub: { zh: "NXDOMAIN 或 SERVFAIL", en: "NXDOMAIN or SERVFAIL" } },
          },
        ],
      },
      {
        title: { zh: "应答", en: "Answer" },
        tone: "green",
        steps: [
          { title: { zh: "记住每个 IP 对应的域名", en: "Remember the domain of each IP" }, sub: { zh: "之后的连接由此找回域名", en: "later connections find their domain with it" } },
          { title: { zh: "把真实 IP 发给应用", en: "Send the real IP to the app" } },
        ],
      },
    ]) + 1;
  },
};

export default dns;
