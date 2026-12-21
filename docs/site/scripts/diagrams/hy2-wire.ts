import { LABEL_W, notes, rowLabel, rowList } from "./_packet";
import { packetRow, zoom, type Diagram } from "./lib";

const hy2Wire: Diagram = {
  name: "hy2-wire",
  label: { zh: "Hysteria 2 封装结构与混淆层", en: "Hysteria 2 encapsulation and obfuscation" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    const h = 52;

    let y = 4;
    rowLabel(c, y, h, { zh: "封装", en: "On the wire" }, { zh: "每个 UDP 包", en: "per UDP packet" });
    const stack = packetRow(c, x, y, w, h, [
      { name: "IPv4 / IPv6", w: 1.3 },
      { name: "UDP", sub: { zh: "端口跳跃", en: "port hopping" }, w: 1.2 },
      { name: "Salamander", sub: "8B salt + BLAKE2b", w: 1.6, tone: "amber", optional: true },
      { name: "QUIC / TLS 1.3", sub: "ALPN h3 · Parrot / ECH", w: 2, tone: "blue" },
      { name: "HTTP/3", sub: "POST /auth", w: 1.6, tone: "green" },
    ]);

    const y2 = y + h + 44;
    zoom(c, stack[4], y + h, x, w, y2);
    rowLabel(c, y2, 102, { zh: "认证之后", en: "After /auth" }, { zh: "按结果分流", en: "by auth result" });
    y = rowList(
      c,
      x,
      y2,
      w,
      [
        {
          name: "TCP",
          tone: "green",
          a: { zh: "HTTP 233 · QUIC 双向流，首帧 0x401", en: "HTTP 233 · QUIC stream, frame 0x401" },
          b: { zh: "0-RTT ≤ 64 KiB", en: "0-RTT ≤ 64 KiB" },
        },
        {
          name: "UDP",
          tone: "blue",
          a: { zh: "HTTP 233 · QUIC DATAGRAM，无队头阻塞", en: "HTTP 233 · QUIC DATAGRAM, no HoL" },
          b: { zh: "分片重组 · Fullcone", en: "fragmented · Fullcone" },
        },
        {
          name: { zh: "未认证", en: "unauthed" },
          tone: "red",
          mono: false,
          a: { zh: "masquerade 伪装响应", en: "masquerade response" },
          b: "404 · string · file · proxy",
        },
      ],
      { nameW: 120, aMax: 290, bMax: 200 },
    );

    y += 26;
    return notes(c, x, y, w, [
      {
        zh: "Salamander：每包 +8B 随机盐 → QUIC udp-mtu 上限减 8B，并强制关闭 UDP GSO。",
        en: "Salamander adds an 8B salt per packet: QUIC udp-mtu shrinks by 8B and UDP GSO is off.",
      },
      {
        zh: "端口跳跃：客户端按 hop-interval（≥ 5s）切换端口；服务端最多展开 256 个套接字。",
        en: "Port hopping: client switches every hop-interval (≥ 5s); server opens at most 256 sockets.",
      },
    ]) + 6;
  },
};

export default hy2Wire;
