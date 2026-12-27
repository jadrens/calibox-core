import type { Diagram } from "./lib";
import { GUTTER, caption, laneHeaders, lifelines, msg, noteCards2, phase, type Lane } from "./_seq";

const hy2CcLifecycle: Diagram = {
  name: "hy2-cc-lifecycle",
  label: { zh: "Hysteria 2 生命周期、0-RTT 与 Brutal 协商", en: "Hysteria 2 lifecycle and Brutal negotiation" },
  draw(c) {
    const client: Lane = {
      x: GUTTER + 76,
      title: "Client",
      sub: { zh: "默认 Chrome Parrot", en: "Chrome Parrot on" },
      tone: "blue",
    };
    const server: Lane = {
      x: c.width - 76,
      title: "Server",
      sub: { zh: "无状态 Ticketer", en: "stateless ticketer" },
      tone: "green",
    };
    const lanes = [client, server];

    const top = laneHeaders(c, lanes, 0, 148);
    let y = top + 36;

    // QUIC
    const p1 = y - 22;
    y += msg(c, client.x, server.x, y, "QUIC ClientHello", {
      sub: { zh: "可选 0-RTT 早期 0x401 流 · ≤ 64 KiB", en: "optional 0-RTT early 0x401 streams · ≤ 64 KiB" },
    });
    phase(c, p1, y - 28, "QUIC", "TLS 1.3 · h3", "neutral");

    // Auth
    const p2 = y - 22;
    y += msg(c, client.x, server.x, y, "POST /auth", {
      sub: "Hysteria-Auth · Hysteria-CC-RX: down",
      tone: "blue",
    });
    y += msg(c, server.x, client.x, y, "HTTP 233 HyOK", {
      sub: "Hysteria-CC-RX: server_down · Hysteria-UDP: true",
      tone: "green",
    });
    phase(c, p2, y - 28, { zh: "认证", en: "Auth" }, { zh: "HTTP/3", en: "HTTP/3" }, "blue");

    // 0-RTT rejected
    const p3 = y - 22;
    y += msg(c, client.x, server.x, y, { zh: "0-RTT 被拒 → 重新认证", en: "0-RTT rejected → re-auth" }, {
      sub: { zh: "完整握手后单次重发早期流数据（≤ 64 KiB）", en: "after full handshake, resend early data once (≤ 64 KiB)" },
      tone: "red",
      dash: true,
    });
    phase(c, p3, y - 18, { zh: "回退", en: "Fallback" }, undefined, "red");
    lifelines(c, lanes, top, y - 18);

    y += 18;
    caption(c, 0, y, { zh: "拥塞控制与 Parrot", en: "Congestion control and Parrot" });
    y += 16;
    const h = noteCards2(
      c,
      y,
      {
        title: { zh: "Brutal 协商（1024 进制）", en: "Brutal (1024-base rates)" },
        tone: "amber",
        lines: [
          { zh: "brutal：min(本端 up, 对端 down)", en: "brutal: min(local up, peer down)" },
          { zh: "缺省 / auto / 0 → 回落 BBR", en: "missing / auto / 0 → falls back to BBR" },
          { zh: "force-brutal：忽略对端，恒按 up", en: "force-brutal: ignores peer, always up" },
        ],
      },
      {
        title: { zh: "丢包补偿 · Parrot", en: "Loss comp · Parrot" },
        tone: "violet",
        lines: [
          { zh: "5×1s 桶，≥ 50 样本，上限 2.5×（60%）", en: "5×1s buckets, ≥ 50 samples, ≤ 2.5× (60%)" },
          { zh: "send-earlydata → 关闭 Parrot", en: "send-earlydata → Parrot off" },
          { zh: "ech-config → 关闭 Parrot", en: "ech-config → Parrot off" },
        ],
      },
    );
    return y + h + 2;
  },
};

export default hy2CcLifecycle;
