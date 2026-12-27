import { LABEL_W, rowLabel, rowList } from "./_packet";
import { packetRow, zoom, type Diagram, type L } from "./lib";

const VERSION: L = { zh: "版本", en: "Ver" };
const ADDONS_LENGTH: L = { zh: "长度", en: "Len" };
const ADDONS: L = { zh: "附加区", en: "Addons" };
const DATA: L = { zh: "业务数据", en: "Data" };

const vlessWire: Diagram = {
  name: "vless-wire",
  label: { zh: "VLESS 请求和应答的格式", en: "VLESS request and response format" },
  draw(c) {
    const x = LABEL_W;
    const w = c.width - LABEL_W;
    const h = 52;

    let y = 4;
    rowLabel(c, y, h, { zh: "请求", en: "Request" }, { zh: "客户端 → 服务端", en: "client → server" });
    const request = packetRow(c, x, y, w, h, [
      { name: c.t(VERSION), sub: "1B · 0", w: 1 },
      { name: "UUID", sub: { zh: "16B · 用户", en: "16B · user" }, w: 1.7, tone: "violet" },
      { name: c.t(ADDONS_LENGTH), sub: "1B", w: 0.9 },
      { name: c.t(ADDONS), sub: "0–255B", w: 1.4, tone: "amber" },
      { name: c.t({ zh: "命令", en: "Cmd" }), sub: "1B", w: 0.9, tone: "blue" },
      { name: c.t({ zh: "目标", en: "Target" }), sub: { zh: "Mux 时没有", en: "not for Mux" }, w: 1.7, tone: "blue" },
      { name: c.t(DATA), sub: { zh: "紧跟请求", en: "follows at once" }, w: 1.9, tone: "green" },
    ]);

    const target = y + h + 44;
    zoom(c, request[5], y + h, x, w, target);
    rowLabel(c, target, h, { zh: "目标", en: "Target" }, { zh: "端口在前", en: "port first" });
    packetRow(c, x, target, w, h, [
      { name: c.t({ zh: "端口", en: "Port" }), sub: { zh: "2B · 大端序", en: "2B · big-endian" }, w: 1.6, tone: "blue" },
      { name: c.t({ zh: "地址类型", en: "Type" }), sub: "1B", w: 1.4, tone: "blue" },
      { name: c.t({ zh: "地址", en: "Address" }), sub: { zh: "长度取决于类型", en: "size depends on type" }, w: 4, tone: "blue" },
    ]);

    y = target + h + 22;
    rowLabel(c, y, 34 * 3, { zh: "命令", en: "Command" });
    y = rowList(c, x, y, w, [
      { name: "1", tone: "blue", a: "TCP" },
      { name: "2", tone: "blue", a: "UDP" },
      { name: "3", tone: "blue", a: { zh: "Mux，用于 XUDP", en: "Mux, used by XUDP" } },
    ], { nameW: 60 });

    y += 22;
    rowLabel(c, y, 34 * 3, { zh: "地址类型", en: "Address type" });
    y = rowList(c, x, y, w, [
      { name: "1", tone: "blue", a: "IPv4", b: "4B" },
      { name: "2", tone: "blue", a: { zh: "域名", en: "Domain" }, b: { zh: "1B 长度 + 域名", en: "1B length + domain" } },
      { name: "3", tone: "blue", a: "IPv6", b: "16B" },
    ], { nameW: 60 });

    y += 22;
    c.line(0, y, c.width, y, { stroke: c.p.line, dash: true });
    y += 22;
    rowLabel(c, y, h, { zh: "应答", en: "Response" }, { zh: "服务端 → 客户端", en: "server → client" });
    packetRow(c, x, y, w, h, [
      { name: c.t(VERSION), sub: "1B · 0", w: 1 },
      { name: c.t(ADDONS_LENGTH), sub: { zh: "1B · 通常为 0", en: "1B · usually 0" }, w: 1.7 },
      { name: c.t(ADDONS), sub: "0–255B", w: 1.4, tone: "amber" },
      { name: c.t(DATA), sub: { zh: "目标返回的数据", en: "from the target" }, w: 4, tone: "green" },
    ]);
    return y + h + 4;
  },
};

export default vlessWire;
