import { type Diagram } from "./lib";
import { LABEL_W, band, chipGrid, rowLabel } from "./_stack";

const ssTransportUot: Diagram = {
  name: "ss-transport-uot",
  label: { zh: "Shadowsocks 统一 transport 与 UoT v1/v2", en: "Shadowsocks unified transport and UoT" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    let y = 4;

    // 1. What rides on transport.type
    rowLabel(c, y, 48, { zh: "承载内容", en: "Payload" }, { zh: "经 transport", en: "via transport" });
    y += chipGrid(c, x, y, w, 2, [
      { name: "TCP stream", sub: { zh: "SS / SS2022 加密帧", en: "SS / SS2022 frames" }, tone: "blue" },
      { name: "UoT v1 / v2", sub: "sp[.v2].udp-over-tcp.arpa:0", tone: "violet" },
    ]);
    const half = (w - 8) / 2;
    for (const ax of [x + half / 2, x + half * 1.5 + 8]) {
      c.line(ax, y + 4, ax, y + 24, { stroke: c.p.faint, arrow: true });
    }
    y += 30;

    // 2. transport.type
    rowLabel(c, y, 48, "transport.type", { zh: "TCP 类载体", en: "TCP carriers" });
    y += chipGrid(c, x, y, w, 4, [
      { name: "tcp", sub: { zh: "默认，原生", en: "default, native" }, tone: "blue" },
      { name: "tcp-plug-obfs", sub: "HTTP / TLS", tone: "blue" },
      { name: "ws-plug-v2ray", sub: "WS / WSS", tone: "blue" },
      { name: "tcp-plug-sip003", sub: { zh: "外部子进程", en: "external process" }, tone: "blue" },
      { name: "adtp-udp", sub: "UDP · UoT v2", tone: "green" },
      { name: "adtp-ftcp-driver", sub: "eBPF · UoT v2", tone: "green" },
      { name: "adtp-ftcp-tun", sub: "TUN · UoT v2", tone: "green" },
      { name: "adtp-ftcp-raw", sub: "raw socket · UoT v2", tone: "green" },
    ]);
    y += 20;

    // 3. Native UDP socket (bypasses transport.type)
    rowLabel(c, y, 40, { zh: "原生 UDP", en: "Native UDP" }, "enable-udp");
    band(
      c,
      x,
      y,
      w,
      40,
      "UDP socket",
      {
        zh: "仅 tcp 时 · 单包 ≤ 65507B · 512 会话 × 8 包 · 空闲 120s",
        en: "tcp only · ≤ 65507B/packet · 512 sessions × 8 queued · 120s idle",
      },
      "neutral",
      { titleW: 132, dashed: true },
    );
    y += 40 + 24;

    c.text(
      x,
      y,
      {
        zh: "adtp-* 上开启 enable-udp 时自动强制 UoT v2。",
        en: "enable-udp over adtp-* automatically forces UoT v2.",
      },
      { size: 12, fill: c.p.muted, maxWidth: w },
    );
    c.text(
      x,
      y + 18,
      {
        zh: "UoT v2 帧：is_connect (1B) + 目标地址 + [Length (2B) + Datagram]*",
        en: "UoT v2 frame: is_connect (1B) + target addr + [Length (2B) + Datagram]*",
      },
      { size: 12, fill: c.p.muted, maxWidth: w },
    );
    return y + 26;
  },
};

export default ssTransportUot;
