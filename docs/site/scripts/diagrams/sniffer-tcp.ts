import { laneHeaders, lifelines, msg, phase, type Lane } from "./_seq";
import type { Canvas, Diagram, L, Tone } from "./lib";

const APP = 210;
const CORE = 460;
const SERVER = 712;

/** A step inside the core, drawn on its lifeline. */
function step(c: Canvas, y: number, title: L, sub: L, tone: Tone) {
  const t = c.p.tones[tone];
  const w = 230;
  c.rect(CORE - w / 2, y, w, 50, { fill: t.fill, stroke: t.stroke, rx: 6 });
  c.text(CORE, y + 21, title, { size: 13, weight: 600, anchor: "middle", fill: t.text, maxWidth: w - 12 });
  c.text(CORE, y + 39, sub, { size: 11.5, anchor: "middle", fill: c.p.muted, maxWidth: w - 12 });
}

const snifferTcp: Diagram = {
  name: "sniffer-tcp",
  label: { zh: "嗅探 TCP 连接的过程", en: "How a TCP connection is sniffed" },
  width: 790,
  draw(c) {
    const lanes: Lane[] = [
      { x: APP, title: { zh: "应用", en: "App" }, tone: "blue" },
      { x: CORE, title: "calibox-core", tone: "violet" },
      { x: SERVER, title: { zh: "服务器", en: "Server" }, tone: "green" },
    ];
    const top = laneHeaders(c, lanes, 0);
    const end = 676;
    lifelines(c, lanes, top, end);

    msg(c, APP, CORE, 88, "SYN", { tone: "blue" });
    msg(c, CORE, APP, 126, "SYN-ACK", { tone: "violet", sub: { zh: "由内核应答，而非服务器", en: "from the core, not the server" } });
    msg(c, APP, CORE, 178, "ACK", { tone: "blue" });
    phase(c, 70, 186, { zh: "1. 接受连接", en: "1. Accept" }, { zh: "尚未连接服务器", en: "no server yet" }, "blue");

    msg(c, APP, CORE, 238, { zh: "首段数据", en: "First data" }, { tone: "blue", sub: { zh: "ClientHello 或 GET /", en: "ClientHello, or GET /" } });
    step(c, 274, { zh: "读取域名", en: "Read the domain" }, { zh: "数据保留，不解密", en: "keep the data, decrypt nothing" }, "violet");
    step(c, 336, { zh: "匹配 route", en: "Match route" }, { zh: "选择 DIRECT、代理或 REJECT", en: "DIRECT, a proxy or REJECT" }, "violet");
    phase(c, 220, 386, { zh: "2. 嗅探", en: "2. Sniff" }, { zh: "最多 timeout", en: "up to timeout" }, "violet");

    msg(c, CORE, SERVER, 438, { zh: "新的 TCP 连接", en: "New TCP connection" }, { tone: "violet", sub: { zh: "直接连接，或经由代理", en: "directly, or through a proxy" } });
    msg(c, CORE, SERVER, 498, { zh: "同一段首段数据", en: "The same first data" }, { tone: "violet", sub: { zh: "原样转发", en: "unchanged" } });
    phase(c, 420, 518, { zh: "3. 连接", en: "3. Connect" }, { zh: "连接服务器", en: "to the server" }, "green");

    msg(c, SERVER, CORE, 574, { zh: "应答", en: "Answer" }, { tone: "green" });
    msg(c, CORE, APP, 574, { zh: "应答", en: "Answer" }, { tone: "green" });
    msg(c, APP, CORE, 616, { zh: "后续数据", en: "More data" }, { tone: "blue" });
    msg(c, CORE, SERVER, 616, { zh: "后续数据", en: "More data" }, { tone: "blue" });
    phase(c, 556, 634, { zh: "4. 转发", en: "4. Forward" }, { zh: "双向", en: "both ways" }, "neutral");
    return end;
  },
};

export default snifferTcp;
