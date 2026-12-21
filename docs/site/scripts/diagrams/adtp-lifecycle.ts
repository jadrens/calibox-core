import type { Diagram } from "./lib";
import { GUTTER, caption, laneHeaders, lifelines, msg, noteCards2, phase, type Lane } from "./_seq";

const adtpLifecycle: Diagram = {
  name: "adtp-lifecycle",
  label: { zh: "ADTP 握手时序与双模式硬隔离", en: "ADTP handshake and dual-mode isolation" },
  draw(c) {
    const client: Lane = { x: GUTTER + 76, title: "Client", sub: "adtp-ftcp / udp", tone: "blue" };
    const server: Lane = {
      x: c.width - 76,
      title: "Server",
      sub: { zh: "防重放 ±30s", en: "replay window ±30s" },
      tone: "green",
    };
    const lanes = [client, server];

    const top = laneHeaders(c, lanes, 0, 148);
    let y = top + 36;
    const lifeStart = top;

    // Fake-TCP handshake
    const p1 = y - 22;
    y += msg(c, client.x, server.x, y, "SYN", { sub: { zh: "32B · MSS / SACK / WScale · 无 TS", en: "32B · MSS / SACK / WScale · no TS" } });
    y += msg(c, server.x, client.x, y, "SYN+ACK", { sub: { zh: "32B · 对称选项 · 无 TS", en: "32B · mirrored options · no TS" } });
    phase(c, p1, y - 28, { zh: "Fake-TCP", en: "Fake-TCP" }, { zh: "仅 ftcp-*", en: "ftcp-* only" }, "amber");

    // 0-RTT
    const p2 = y - 22;
    y += msg(c, client.x, server.x, y, "ACK|PSH + CLIENT_HELLO", {
      sub: { zh: "20B 头 · 0-RTT 早数据", en: "20B header · 0-RTT early data" },
      tone: "blue",
    });
    y += msg(c, server.x, client.x, y, "SERVER_HELLO", {
      sub: { zh: "正常：时间戳在窗口内且 nonce 未见过", en: "normal: timestamp in window, fresh nonce" },
      tone: "green",
    });
    y += msg(c, server.x, client.x, y, "RETRY", {
      sub: { zh: "重放或超窗：无状态重试，转 1-RTT", en: "replay / out of window: stateless, 1-RTT" },
      tone: "red",
      dash: true,
    });
    phase(c, p2, y - 18, "0-RTT", { zh: "ADTP 握手", en: "ADTP hello" }, "blue");
    lifelines(c, lanes, lifeStart, y - 18);

    // Mode isolation
    y += 18;
    caption(c, 0, y, { zh: "conn_id 最低位硬隔离：整条连接只用一种模式", en: "conn_id LSB isolates modes for the whole connection" });
    y += 16;
    const h = noteCards2(
      c,
      y,
      {
        title: { zh: "fec · cid & 1 = 0（默认）", en: "fec · cid & 1 = 0 (default)" },
        tone: "green",
        lines: [
          { zh: "UtilityOptimizer(x, y, dial) 驱动", en: "driven by UtilityOptimizer(x, y, dial)" },
          { zh: "GF(2⁸) RLC / RS-Block / XOR-Tail", en: "GF(2⁸) RLC / RS-Block / XOR-Tail" },
          { zh: "FEC_ACK + 低频 ARQ 兜底", en: "FEC_ACK + low-rate ARQ" },
          { zh: "无丢包时冗余收敛至 ≈ 0%", en: "redundancy → ≈ 0% on clean links" },
        ],
      },
      {
        title: { zh: "retransmit · cid & 1 = 1", en: "retransmit · cid & 1 = 1" },
        tone: "blue",
        lines: [
          { zh: "零 FEC 内存分配与等待", en: "no FEC allocation or grace wait" },
          { zh: "RETX_ACK + RACK-TLP", en: "RETX_ACK + RACK-TLP" },
          { zh: "BBRv3 / Copa / Brutal(-Guarded)", en: "BBRv3 / Copa / Brutal(-Guarded)" },
          { zh: "dial 必须为 0，拒收 FEC 帧", en: "dial must be 0; FEC frames rejected" },
        ],
      },
    );
    return y + h + 2;
  },
};

export default adtpLifecycle;
