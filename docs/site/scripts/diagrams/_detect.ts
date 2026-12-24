// Protocol detection, shared by the sniffer-detect-* diagrams.
import { flow, type Edge, type Node } from "./_flow";
import type { Canvas, L } from "./lib";

/** One entry of the method table in crates/sniffer/src/detect.rs. */
export interface Method {
  /** Name of the protocol, as in PROTOCOL rules. */
  name: string;
  test: L;
  detail: L;
  /** Whether a rule of the example asks for it. */
  wanted?: boolean;
}

const X = 270;
const TABLE = { x: 60, w: 670, row: 46, head: 34 };

/** `retry` reads more data if the checks cannot decide yet. */
export function detection(c: Canvas, start: Pick<Node, "text" | "sub">, methods: Method[], retry: boolean): number {
  const top = 262;
  const tableEnd = top + TABLE.head + methods.length * TABLE.row;
  const outcome = tableEnd + 70;
  const nodes: Record<string, Node> = {
    rule: {
      x: X,
      y: 29,
      w: 380,
      text: { zh: "连接匹配到 PROTOCOL 规则", en: "A connection reaches a PROTOCOL rule" },
      sub: { zh: "示例：规则中有 tls、ssh 和 dtls", en: "example: the rules name tls, ssh and dtls" },
      tone: "blue",
    },
    known: {
      x: X,
      y: 115,
      w: 380,
      text: { zh: "这条规则的协议都已检查过？", en: "Are the protocols of this rule already checked?" },
      sub: { zh: "每个连接保存两个列表：已检查、结果", en: "each connection has two lists: checked, result" },
    },
    answer: {
      x: 640,
      y: 115,
      w: 180,
      text: { zh: "直接得出结果", en: "Answer at once" },
      sub: { zh: "不读取数据", en: "nothing is read" },
      tone: "green",
    },
    start: { x: X, y: 201, w: 380, tone: "amber", ...start },
    found: {
      x: retry ? 395 : 270,
      y: outcome,
      w: 200,
      text: { zh: "有一个符合", en: "One fits" },
      sub: { zh: "结果 = 该协议", en: "result = this protocol" },
      tone: "green",
    },
    none: {
      x: retry ? 630 : 520,
      y: outcome,
      w: 200,
      text: { zh: "都不符合", en: "None fits" },
      sub: { zh: "结果 = 空", en: "result = empty" },
      tone: "red",
    },
    again: {
      x: 395,
      y: outcome + 90,
      w: 420,
      text: { zh: "记为已检查，规则与结果比较", en: "Mark as checked, compare the rule with the result" },
      sub: { zh: "之后的规则使用同一结果，不再读取", en: "later rules use the same result and read nothing" },
      tone: "blue",
    },
  };
  const edges: Edge[] = [
    { from: "rule", to: "known" },
    { from: "known", to: "answer", out: "right", in: "left", label: { zh: "是", en: "Yes" } },
    { from: "known", to: "start", label: { zh: "否", en: "No" } },
    { from: "found", to: "again", inShift: retry ? 0 : -125 },
    { from: "none", to: "again", inShift: retry ? 150 : 125 },
  ];
  if (retry) {
    nodes.more = {
      x: 160,
      y: outcome,
      w: 200,
      text: { zh: "数据不足以判断", en: "Too little to decide" },
      sub: { zh: "数据更多时可能符合", en: "could fit with more data" },
      tone: "violet",
    };
    edges.push(
      { from: "more", to: "start", out: "left", in: "left", lane: 40, labelAt: [40, 240], label: { zh: "继续读取", en: "Read more" } },
      {
        from: "start",
        to: "none",
        out: "right",
        in: "right",
        lane: 766,
        label: { zh: "超过 timeout", en: "timeout" },
        labelAt: [610, 201],
      },
    );
  }

  const line = c.p.faint;
  const arrow = (d: string) =>
    c.raw(`<path d="${d}" fill="none" stroke="${line}" stroke-width="1.2" marker-end="url(#${c.arrowId(line)})"/>`);
  arrow(`M${X} 228 V${top}`);
  for (const id of retry ? ["more", "found", "none"] : ["found", "none"]) {
    arrow(`M${nodes[id].x} ${tableEnd} V${outcome - 27}`);
  }

  // The method table.
  const { x, w, row, head } = TABLE;
  c.rect(x, top, w, tableEnd - top, { fill: c.p.tones.neutral.fill, stroke: c.p.tones.neutral.stroke, rx: 6 });
  c.text(x + 16, top + 22, { zh: "方法表：只检查规则中写出的协议", en: "Method table: only the protocols that rules name are checked" }, {
    size: 12.5,
    weight: 600,
    fill: c.p.tones.neutral.text,
    maxWidth: w - 32,
  });
  methods.forEach((method, i) => {
    const y = top + head + i * row;
    const tone = c.p.tones.green;
    c.rect(x + 8, y, w - 16, row - 6, {
      fill: method.wanted ? tone.fill : "none",
      stroke: method.wanted ? tone.stroke : c.p.tones.neutral.stroke,
      rx: 5,
      dash: !method.wanted,
    });
    c.text(x + 24, y + 25, method.name, { size: 13, weight: 600, fill: method.wanted ? tone.text : c.p.muted });
    c.text(x + 104, y + 17, method.test, { size: 12.5, fill: method.wanted ? tone.text : c.p.muted, maxWidth: 450 });
    c.text(x + 104, y + 32, method.detail, { size: 11, fill: c.p.muted, maxWidth: 450 });
    c.text(x + w - 24, y + 25, method.wanted ? { zh: "检查", en: "checked" } : { zh: "跳过", en: "skipped" }, {
      size: 12,
      anchor: "end",
      fill: method.wanted ? tone.text : c.p.muted,
    });
  });
  flow(c, nodes, edges);
  return outcome + 90 + 29;
}
