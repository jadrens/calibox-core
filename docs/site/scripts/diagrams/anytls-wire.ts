import { LABEL_W, notes, rowLabel } from "./_packet";
import { packetRow, zoom, type Diagram } from "./lib";

const anytlsWire: Diagram = {
  name: "anytls-wire",
  label: { zh: "AnyTLS 认证、帧和填充", en: "AnyTLS authentication, frames and padding" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    const h = 52;
    let y = 4;
    rowLabel(c, y, h, { zh: "认证", en: "Authentication" }, { zh: "第 0 个包", en: "packet 0" });
    packetRow(c, x, y, w, h, [
      { name: "SHA-256", sub: { zh: "32B · 口令的摘要", en: "32B · of the password" }, w: 2.4, tone: "violet" },
      { name: c.t({ zh: "长度", en: "Len" }), sub: "2B", w: 1 },
      { name: c.t({ zh: "填充", en: "Padding" }), sub: { zh: "默认 30B", en: "30B by default" }, w: 2, tone: "amber" },
    ]);

    y += h + 24;
    rowLabel(c, y, h, { zh: "之后的包", en: "Later packets" }, { zh: "按规则定长", en: "sized by rules" });
    const cells = packetRow(c, x, y, w, h, [
      { name: c.t({ zh: "数据帧", en: "Data frame" }), sub: { zh: "代理的内容", en: "proxied content" }, w: 3, tone: "green" },
      { name: c.t({ zh: "填充帧", en: "Padding frame" }), sub: { zh: "接收方丢弃", en: "dropped by the receiver" }, w: 2, tone: "amber" },
    ]);

    const frame = y + h + 44;
    zoom(c, cells[0], y + h, x, w, frame);
    rowLabel(c, frame, h, { zh: "帧", en: "Frame" }, { zh: "头部 7 字节", en: "7-byte header" });
    packetRow(c, x, frame, w, h, [
      { name: c.t({ zh: "命令", en: "Cmd" }), sub: "1B", w: 1, tone: "blue" },
      { name: c.t({ zh: "流 ID", en: "Stream ID" }), sub: "4B", w: 1.7, tone: "blue" },
      { name: c.t({ zh: "长度", en: "Len" }), sub: "2B", w: 1, tone: "blue" },
      { name: c.t({ zh: "数据", en: "Data" }), sub: "≤ 65535B", w: 3.2, tone: "green" },
    ]);
    y = frame + h + 22;
    return notes(c, x, y, w, [
      { zh: "以上内容全部在外层 TLS 中传输。流 ID 区分同一连接上先后的请求。", en: "All of this travels inside the outer TLS. Stream IDs tell apart the requests on a connection." },
    ]) + 6;
  },
};

export default anytlsWire;
