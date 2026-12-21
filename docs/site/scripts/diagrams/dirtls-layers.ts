import { type Diagram } from "./lib";
import { LABEL_W, band, chipGrid, rowLabel } from "./_stack";

const dirtlsLayers: Diagram = {
  name: "dirtls-layers",
  label: { zh: "VLESS / DirTLS 协议栈与安全边界", en: "VLESS DirTLS layers and security boundaries" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    const h = 40;
    const gap = 8;
    let y = 4;

    const layers = [
      {
        label: "L5",
        sub: { zh: "业务流", en: "Streams" },
        title: "TCP / XUDP",
        detail: { zh: "XUDP：source 8B GlobalID / multi-session 16b SessionID", en: "XUDP: source 8B GlobalID / multi-session 16b SessionID" },
        tone: "neutral" as const,
      },
      {
        label: "L4",
        sub: "VLESS v0",
        title: "UUID 16B",
        detail: { zh: "+ Protobuf addons (Flow / Seed) + 目标地址/端口", en: "+ Protobuf addons (Flow / Seed) + target addr/port" },
        tone: "blue" as const,
      },
      {
        label: "L3",
        sub: { zh: "PQ 加密（可选）", en: "PQ (optional)" },
        title: "mlkem768x25519plus",
        detail: { zh: "启用后绕过 DirTLS 拼接与 splice(2)", en: "bypasses DirTLS splicing and splice(2)" },
        tone: "violet" as const,
        dashed: true,
      },
      {
        label: "L2",
        sub: { zh: "Vision 流控", en: "Vision" },
        title: "Cmd 0 / 1 / 2",
        detail: { zh: "0 填充 · 1 结束 · 2 Direct 穿透", en: "0 padding · 1 end · 2 direct" },
        tone: "green" as const,
      },
    ];

    for (const l of layers) {
      rowLabel(c, y, h, l.label, l.sub);
      band(c, x, y, w, h, l.title, l.detail, l.tone, { dashed: l.dashed, titleW: 190 });
      y += h + gap;
    }

    // L1 transport grid
    y += 10;
    rowLabel(c, y, 48, "L1", { zh: "transport.type", en: "transport.type" });
    const gh = chipGrid(c, x, y, w, 4, [
      { name: "dirtls-reality-vision", sub: "splice + UpgradeTag", tone: "amber", span: 2 },
      { name: "reality-vision", sub: { zh: "标准 REALITY", en: "standard REALITY" }, tone: "amber" },
      { name: "tls", sub: "ECH / mTLS", tone: "blue" },
      { name: "ws / wss", sub: "Early Data", tone: "blue" },
      { name: "xhttp", sub: "HTTP/1.1 · h2", tone: "blue" },
      { name: "adtp-*", sub: "UDP / eBPF / TUN", tone: "green" },
      { name: "tcp", sub: { zh: "裸流", en: "raw stream" } },
    ]);
    y += gh + 22;

    c.text(
      x,
      y,
      {
        zh: "X25519MLKEM768 (0x11ec) · ML-DSA-65 · Chrome 155 指纹仅作用于 REALITY ClientHello",
        en: "X25519MLKEM768 (0x11ec) · ML-DSA-65 · Chrome 155 apply to REALITY ClientHello only",
      },
      { size: 12, fill: c.p.muted, maxWidth: w },
    );
    return y + 8;
  },
};

export default dirtlsLayers;
