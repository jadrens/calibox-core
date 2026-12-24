import { laneHeaders, lifelines, msg, phase, type Lane } from "./_seq";
import type { Canvas, Diagram, L, Tone } from "./lib";

const TCP = { app: 160, core: 370 };
const UDP = { app: 510, core: 724 };
const BOX = 124;

/** What the core does, drawn on its lifeline. */
function step(c: Canvas, x: number, y: number, title: L, sub: L, tone: Tone) {
  const t = c.p.tones[tone];
  c.rect(x - BOX / 2, y, BOX, 46, { fill: t.fill, stroke: t.stroke, rx: 6 });
  c.text(x, y + 19, title, { size: 12.5, weight: 600, anchor: "middle", fill: t.text, maxWidth: BOX - 8 });
  c.text(x, y + 36, sub, { size: 11.5, anchor: "middle", fill: c.p.muted, maxWidth: BOX - 8 });
}

const routeSessions: Diagram = {
  name: "route-sessions",
  label: { zh: "TCP 连接与 UDP 会话的开始和结束", en: "How a TCP connection and a UDP session start and end" },
  width: 790,
  draw(c) {
    const app: L = { zh: "应用", en: "App" };
    const lanes: Lane[] = [
      { x: TCP.app, title: app, sub: "TCP", tone: "blue" },
      { x: TCP.core, title: "calibox-core", sub: "TCP", tone: "violet" },
      { x: UDP.app, title: app, sub: "UDP", tone: "blue" },
      { x: UDP.core, title: "calibox-core", sub: "UDP", tone: "violet" },
    ];
    const end = 742;
    lifelines(c, lanes, laneHeaders(c, lanes, 0, 106), end);
    const check: L = { zh: "检查 route", en: "Check route" };

    // 1. Start
    msg(c, TCP.app, TCP.core, 92, "SYN", { tone: "blue" });
    msg(c, TCP.core, TCP.app, 128, "SYN-ACK", { tone: "violet" });
    msg(c, TCP.app, TCP.core, 164, "ACK", { tone: "blue" });
    msg(c, UDP.app, UDP.core, 164, { zh: "第一个数据包", en: "First packet" }, { tone: "blue" });
    step(c, TCP.core, 184, check, { zh: "新连接", en: "new connection" }, "green");
    step(c, UDP.core, 184, check, { zh: "新会话", en: "new session" }, "green");
    phase(c, 74, 230, { zh: "1. 开始", en: "1. Start" }, undefined, "green");

    // 2. Open
    msg(c, TCP.app, TCP.core, 286, { zh: "数据", en: "Data" }, { tone: "blue" });
    msg(c, TCP.core, TCP.app, 322, { zh: "数据", en: "Data" }, { tone: "violet" });
    msg(c, UDP.app, UDP.core, 286, { zh: "数据包", en: "Packet" }, { tone: "blue" });
    msg(c, UDP.core, UDP.app, 322, { zh: "数据包", en: "Packet" }, { tone: "violet" });
    step(c, TCP.core, 342, { zh: "同一出站", en: "Same outbound" }, { zh: "静默时保持打开", en: "silence is fine" }, "neutral");
    step(c, UDP.core, 342, { zh: "同一出站", en: "Same outbound" }, { zh: "重新计时", en: "restart the timer" }, "neutral");
    phase(c, 268, 388, { zh: "2. 使用中", en: "2. In use" }, undefined, "neutral");

    // 3. End
    msg(c, TCP.app, TCP.core, 444, "FIN", { tone: "blue" });
    msg(c, TCP.core, TCP.app, 480, "FIN", { tone: "violet", sub: { zh: "或任意一方发送 RST", en: "or RST from either side" } });
    const t = c.p.tones.amber;
    c.rect(UDP.app - 34, 428, UDP.core - UDP.app + 68, 64, { fill: t.fill, stroke: t.stroke, dash: true, rx: 8 });
    c.text((UDP.app + UDP.core) / 2, 456, { zh: "双向都没有数据包", en: "No packets in either direction" }, { size: 12.5, weight: 600, anchor: "middle", fill: t.text });
    c.text((UDP.app + UDP.core) / 2, 475, "udp-session-idle-secs", { size: 11.5, mono: true, anchor: "middle", fill: c.p.muted });
    step(c, TCP.core, 512, { zh: "已关闭", en: "Closed" }, { zh: "由信号决定", en: "by a signal" }, "red");
    step(c, UDP.core, 512, { zh: "已过期", en: "Expired" }, { zh: "由计时器决定", en: "by the timer" }, "red");
    phase(c, 426, 558, { zh: "3. 结束", en: "3. End" }, undefined, "red");

    // 4. The same addresses again
    msg(c, TCP.app, TCP.core, 622, "SYN", { tone: "blue", sub: { zh: "相同端口", en: "same ports" } });
    msg(c, UDP.app, UDP.core, 622, { zh: "数据包", en: "Packet" }, { tone: "blue", sub: { zh: "相同端口", en: "same ports" } });
    step(c, TCP.core, 656, check, { zh: "总是新连接", en: "always new" }, "green");
    step(c, UDP.core, 656, check, { zh: "仅在过期后", en: "only if expired" }, "amber");
    phase(c, 604, 702, { zh: "4. 再次使用", en: "4. Again" }, undefined, "green");
    return end;
  },
};

export default routeSessions;
