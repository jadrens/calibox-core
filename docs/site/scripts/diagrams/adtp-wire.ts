import { packetRow, zoom, type Canvas, type Diagram, type L, type Tone } from "./lib";

const LABEL_W = 116;

function rowLabel(c: Canvas, y: number, h: number, title: L, sub: L) {
  c.text(0, y + h / 2 - 2, title, { size: 13, weight: 650 });
  c.text(0, y + h / 2 + 15, sub, { size: 12, fill: c.p.muted });
}

const adtpWire: Diagram = {
  name: "adtp-wire",
  label: { zh: "ADTP v1 线缆格式与三种传输载体", en: "ADTP v1 wire format and carriers" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    const h = 52;

    // 1. Outer encapsulation (Fake-TCP carriers)
    let y = 8;
    rowLabel(c, y, h, { zh: "外层封装", en: "On the wire" }, { zh: "adtp-ftcp-*", en: "adtp-ftcp-*" });
    const outer = packetRow(c, x, y, w, h, [
      { name: "IPv4 / IPv6", sub: "20B / 40B", w: 2.1 },
      { name: "Fake-TCP", sub: { zh: "20B · 无 TS 选项", en: "20B · no TS option" }, w: 2.5, tone: "amber" },
      { name: "len", sub: "2B BE", w: 1, tone: "violet" },
      { name: "ADTP packet", sub: { zh: "N 字节", en: "N bytes" }, w: 3.4, tone: "green" },
    ]);

    // 2. ADTP packet
    const y2 = y + h + 46;
    zoom(c, outer[3], y + h, x, w, y2);
    rowLabel(c, y2, h, { zh: "ADTP 包", en: "ADTP packet" }, { zh: "AEAD 可选", en: "AEAD optional" });
    const pkt = packetRow(c, x, y2, w, h, [
      { name: { zh: "基础头", en: "Header" }, sub: "10B", w: 1.6, tone: "blue", mono: false },
      { name: "ext", sub: "ext_len 2B + TLV[]", w: 2.6, tone: "violet", optional: true },
      { name: "Frames", sub: "STREAM · DATAGRAM · FEC_ACK · RETX_ACK", w: 4.3, tone: "green" },
      { name: "Tag", sub: "0B / 16B", w: 1.3, tone: "amber" },
    ]);

    // 3. Base header, bit-level
    const y3 = y2 + h + 58;
    zoom(c, pkt[0], y2 + h, x, w, y3 - 18);
    rowLabel(c, y3, h, { zh: "基础头", en: "Base header" }, { zh: "10 字节 · 大端", en: "10 bytes · BE" });
    packetRow(
      c,
      x,
      y3,
      w,
      h,
      [
        { name: "ver", sub: "4b", w: 8, tone: "blue" },
        { name: "type", sub: "3b", w: 8, tone: "blue" },
        { name: "ext", sub: "1b", w: 8, tone: "violet" },
        { name: "flags", sub: "6b", w: 8, tone: "blue" },
        { name: "chk2", sub: "2b", w: 8, tone: "amber" },
        { name: "conn_id", sub: { zh: "32b · 最低位 = 模式", en: "32b · LSB = mode" }, w: 31, tone: "green" },
        { name: "packet_number", sub: { zh: "32b · 单调递增", en: "32b · monotonic" }, w: 31, tone: "blue" },
      ],
      { ticks: ["0", "4", "7", "8", "14", "16", "48", "80"] },
    );
    const noteY = y3 + h + 24;
    c.text(
      x,
      noteY,
      {
        zh: "ext = 1 时追加扩展区（握手 / 协商 / 重试）；数据面 ext = 0，零额外开销。",
        en: "ext = 1 appends the extension area (handshake / retry); the data path uses ext = 0.",
      },
      { size: 12, fill: c.p.muted, maxWidth: w },
    );
    c.text(
      x,
      noteY + 18,
      {
        zh: "conn_id 最低位决定整条连接的模式：0 = fec，1 = retransmit，不可混用。",
        en: "The conn_id LSB fixes the connection mode: 0 = fec, 1 = retransmit.",
      },
      { size: 12, fill: c.p.muted, maxWidth: w },
    );

    // 4. Carriers
    const y4 = noteY + 46;
    rowLabel(c, y4, 40, { zh: "四种载体", en: "Carriers" }, { zh: "上层完全一致", en: "same inner packet" });
    const carriers: { name: string; tone: Tone; a: L; b: L }[] = [
      {
        name: "adtp-udp",
        tone: "blue",
        a: { zh: "IP + UDP，外层 28B / 48B", en: "IP + UDP, 28B / 48B outer" },
        b: { zh: "跨平台 · 无需特权", en: "cross-platform · unprivileged" },
      },
      {
        name: "adtp-ftcp-driver",
        tone: "green",
        a: { zh: "eBPF TCX/XDP 原地改写头部", en: "eBPF TCX/XDP in-place rewrite" },
        b: { zh: "双栈 · CAP_BPF + NET_ADMIN", en: "dual-stack · CAP_BPF + NET_ADMIN" },
      },
      {
        name: "adtp-ftcp-tun",
        tone: "amber",
        a: { zh: "专用 /30 TUN + nftables NAT", en: "dedicated /30 TUN + nftables NAT" },
        b: { zh: "仅 IPv4 · CAP_NET_ADMIN", en: "IPv4 only · CAP_NET_ADMIN" },
      },
      {
        name: "adtp-ftcp-raw",
        tone: "violet",
        a: { zh: "原始套接字 + nftables 拦 RST", en: "raw sockets + nftables RST drop" },
        b: { zh: "双栈 · NET_RAW + NET_ADMIN", en: "dual-stack · NET_RAW + NET_ADMIN" },
      },
    ];
    const rh = 34;
    c.rect(x, y4, w, rh * carriers.length, { fill: c.p.surface, stroke: c.p.line, rx: 8 });
    carriers.forEach((cr, i) => {
      const ry = y4 + i * rh;
      const t = c.p.tones[cr.tone];
      if (i > 0) c.line(x, ry, x + w, ry, { stroke: c.p.line });
      c.rect(x + 12, ry + 11, 4, 12, { fill: t.stroke, rx: 2 });
      c.text(x + 26, ry + 22, cr.name, { size: 13, weight: 650, mono: true, fill: t.text });
      c.text(x + 172, ry + 22, cr.a, { size: 12.5, maxWidth: 230 });
      c.text(x + w - 14, ry + 22, cr.b, { size: 12.5, fill: c.p.muted, anchor: "end", maxWidth: 230 });
    });
    const ch = rh * carriers.length;

    return y4 + ch + 4;
  },
};
export default adtpWire;
