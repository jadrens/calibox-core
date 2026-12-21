import { LABEL_W, notes, rowLabel } from "./_packet";
import { packetRow, zoom, type Canvas, type Diagram } from "./lib";

function separator(c: Canvas, y: number) {
  c.line(0, y, c.width, y, { stroke: c.p.line, dash: true });
}

const ssWire: Diagram = {
  name: "ss-wire",
  label: { zh: "Shadowsocks / SS2022 / chacha8-lite 帧格式", en: "Shadowsocks SS2022 chacha8-lite framing" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    const h = 52;

    // 1. SIP004
    let y = 4;
    rowLabel(c, y, h, "SIP004 · ss", "AEAD TCP");
    packetRow(c, x, y, w, h, [
      { name: "Salt", sub: "16 / 32B", w: 1.4 },
      { name: "Len", sub: { zh: "2B · 加密", en: "2B · enc" }, w: 1.1, tone: "blue" },
      { name: "Tag", sub: "16B", w: 1, tone: "amber" },
      { name: "Payload", sub: "≤ 16383B", w: 2.6, tone: "green" },
      { name: "Tag", sub: "16B", w: 1, tone: "amber" },
    ]);
    y += h + 12;
    c.text(x, y + 8, { zh: "首个载荷块携带 ATYP + Addr + Port；之后长度块与载荷块交替。", en: "The first payload chunk carries ATYP + Addr + Port; Len / Payload chunks alternate after." }, { size: 12, fill: c.p.muted, maxWidth: w });
    y += 26;
    separator(c, y);

    // 2. SIP022 TCP
    y += 22;
    rowLabel(c, y, h, "SIP022 · TCP", { zh: "BLAKE3 · ±30s", en: "BLAKE3 · ±30s" });
    const tcp = packetRow(c, x, y, w, h, [
      { name: "Salt", sub: "16 / 32B", w: 1.2 },
      { name: "FixedHdr", sub: "11B + Tag", w: 1.8, tone: "violet" },
      { name: "VarHdr", sub: "ATYP+Addr+Port+Pad", w: 2.2, tone: "blue" },
      { name: "AEAD chunks", sub: "≤ 65535B", w: 2.6, tone: "green" },
    ]);
    const yz = y + h + 44;
    zoom(c, tcp[1], y + h, x, w, yz);
    rowLabel(c, yz, h, { zh: "固定头", en: "Fixed header" }, { zh: "11 字节", en: "11 bytes" });
    packetRow(c, x, yz, w, h, [
      { name: "Type", sub: "1B", w: 1, tone: "violet" },
      { name: "Timestamp", sub: { zh: "8B · ±30s 校验", en: "8B · ±30s check" }, w: 8, tone: "violet" },
      { name: "Len", sub: "2B", w: 2, tone: "violet" },
    ]);
    y = yz + h + 22;

    // 3. SIP022 UDP
    rowLabel(c, y, h, "SIP022 · UDP", { zh: "128 包滑窗", en: "128-pkt window" });
    packetRow(c, x, y, w, h, [
      { name: "SessionID", sub: "8B", w: 1.4 },
      { name: "PacketID", sub: { zh: "8B · 防重放", en: "8B · anti-replay" }, w: 1.6, tone: "blue" },
      { name: "AEAD( Type | TS | Pad | Addr | Payload )", sub: "XChaCha / AES", w: 4.4, tone: "green" },
    ]);
    y += h + 20;
    separator(c, y);

    // 4. chacha8-lite
    y += 22;
    rowLabel(c, y, h, "chacha8-lite", { zh: "仅 Calibox 互通", en: "Calibox only" });
    packetRow(c, x, y, w, h, [
      { name: "Len", sub: { zh: "2B · 加密", en: "2B · enc" }, w: 1.1, tone: "blue" },
      { name: "Payload", sub: "≤ 16383B", w: 3, tone: "green" },
      { name: "SipHash-1-3 MAC", sub: "8B", w: 1.7, tone: "amber" },
    ]);
    y += h + 22;
    return notes(c, x, y, w, [
      {
        zh: "连续 ChaCha8 密钥流：无逐块 nonce 重置、无 Poly1305，每块总开销 10B。",
        en: "Continuous ChaCha8 keystream: no per-chunk nonce reset, no Poly1305; 10B overhead per chunk.",
      },
      {
        zh: "2022-blake3-none：保留 SIP022 头与防重放，数据面不加密（可信专线）。",
        en: "2022-blake3-none keeps the SIP022 header and anti-replay, with a plaintext data path.",
      },
    ]) + 6;
  },
};

export default ssWire;
