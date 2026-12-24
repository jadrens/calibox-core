// Decision ladder shared by the sniffer-detect-* diagrams.
import { flow, type Edge, type Node } from "./_flow";
import type { Canvas, L } from "./lib";

export interface Check {
  /** Name of the protocol, as in PROTOCOL rules. */
  name: string;
  test: L;
  detail: L;
  /** What else is found out. */
  result: L;
}

const X = 270;
const RESULT = 632;
const STEP = 88;

const YES: L = { zh: "是", en: "Yes" };
const NO: L = { zh: "否", en: "No" };

/** `retry` reads more data if the checks cannot decide yet. */
export function ladder(c: Canvas, start: Pick<Node, "text" | "sub">, checks: Check[], retry: boolean): number {
  const nodes: Record<string, Node> = { start: { x: X, y: 29, w: 340, tone: "amber", ...start } };
  const edges: Edge[] = [];
  let y = 29 + STEP;
  let last = "start";
  const next = (id: string, node: Node, label?: L) => {
    nodes[id] = node;
    edges.push({ from: last, to: id, label });
    last = id;
    y += STEP;
  };
  checks.forEach((check, i) => {
    const result = `${check.name}-result`;
    nodes[result] = { x: RESULT, y, w: 210, text: check.name, sub: check.result, tone: "green" };
    edges.push({ from: check.name, to: result, out: "right", in: "left", label: YES });
    next(check.name, { x: X, y, w: 340, text: check.test, sub: check.detail }, i ? NO : undefined);
  });
  if (retry) {
    next(
      "more",
      {
        x: X,
        y,
        w: 340,
        text: { zh: "数据更多时可能符合？", en: "Could it still fit with more data?" },
        sub: { zh: "已收到的字节太少，无法判断", en: "too few bytes so far to decide" },
        tone: "violet",
      },
      NO,
    );
    edges.push({ from: "more", to: "start", out: "left", in: "left", lane: 40, at: 0.5, label: YES });
  }
  const end = y;
  next(
    "unknown",
    {
      x: X,
      y,
      w: 340,
      text: { zh: "未知", en: "Unknown" },
      sub: { zh: "PROTOCOL 规则不命中", en: "PROTOCOL rules do not match" },
      tone: "red",
    },
    NO,
  );
  if (retry) {
    edges.push({
      from: "start",
      to: "unknown",
      out: "right",
      in: "right",
      lane: 766,
      label: { zh: "超过 timeout 没有数据", en: "No data before timeout" },
      labelAt: [600, 29],
    });
  }
  flow(c, nodes, edges);
  return end + 29;
}
