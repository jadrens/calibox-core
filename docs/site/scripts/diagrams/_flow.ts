// Flowchart helper: boxes joined by labelled arrows.
import { SANS, esc, textWidth, type Canvas, type L, type Tone } from "./lib";

export interface Node {
  /** Centre. */
  x: number;
  y: number;
  w: number;
  text: L;
  sub?: L;
  tone?: Tone;
}

type Side = "top" | "bottom" | "left" | "right";

export interface Edge {
  from: string;
  to: string;
  label?: L;
  /** Position of the label along the arrow, 0 to 1. */
  at?: number;
  /** Where the arrow leaves and enters. */
  out?: Side;
  in?: Side;
  /** Shifts the ends along their sides, to separate arrows. */
  outShift?: number;
  inShift?: number;
  /** Runs through a vertical lane at this x instead of a curve. */
  lane?: number;
  /** Runs straight through these corners instead of a curve. */
  via?: [x: number, y: number][];
  /** Puts the label here instead of along the arrow. */
  labelAt?: [x: number, y: number];
}

const HEIGHT = 40;
const HEIGHT_SUB = 54;
export const nodeHeight = (n: Node) => (n.sub ? HEIGHT_SUB : HEIGHT);

function port(n: Node, side: Side, shift = 0) {
  const h = nodeHeight(n) / 2;
  if (side === "top") return { x: n.x + shift, y: n.y - h, dx: 0, dy: -1 };
  if (side === "bottom") return { x: n.x + shift, y: n.y + h, dx: 0, dy: 1 };
  if (side === "left") return { x: n.x - n.w / 2, y: n.y + shift, dx: -1, dy: 0 };
  return { x: n.x + n.w / 2, y: n.y + shift, dx: 1, dy: 0 };
}

/** Straight lines through the points, with rounded corners. */
function polyline(points: [number, number][]): string {
  const r = 14;
  const near = (from: [number, number], to: [number, number]) => {
    const d = Math.hypot(to[0] - from[0], to[1] - from[1]);
    const k = Math.min(r, d / 2) / d;
    return `${from[0] + (to[0] - from[0]) * k} ${from[1] + (to[1] - from[1]) * k}`;
  };
  return points
    .map((p, i) => {
      if (i === 0) return `M${p[0]} ${p[1]}`;
      if (i === points.length - 1) return `L${p[0]} ${p[1]}`;
      return `L${near(p, points[i - 1])} Q${p[0]} ${p[1]} ${near(p, points[i + 1])}`;
    })
    .join(" ");
}

export function flow(c: Canvas, nodes: Record<string, Node>, edges: Edge[]) {
  const labels: { x: number; y: number; s: string }[] = [];
  for (const e of edges) {
    const a = port(nodes[e.from], e.out ?? "bottom", e.outShift);
    const b = port(nodes[e.to], e.in ?? "top", e.inShift);
    const t = e.at ?? 0.5;
    let d: string;
    let at: { x: number; y: number };
    if (e.via) {
      d = polyline([[a.x, a.y], ...e.via, [b.x, b.y]]);
      at = { x: e.via[0][0], y: e.via[0][1] };
    } else if (e.lane !== undefined) {
      const r = 14;
      const sa = Math.sign(e.lane - a.x);
      const sb = Math.sign(b.x - e.lane);
      const v = Math.sign(b.y - a.y);
      d =
        `M${a.x} ${a.y} H${e.lane - sa * r} Q${e.lane} ${a.y} ${e.lane} ${a.y + v * r}` +
        ` V${b.y - v * r} Q${e.lane} ${b.y} ${e.lane + sb * r} ${b.y} H${b.x}`;
      at = { x: e.lane, y: a.y + (b.y - a.y) * t };
    } else {
      const pull = Math.max(18, (Math.abs(b.x - a.x) * Math.abs(a.dx) + Math.abs(b.y - a.y) * Math.abs(a.dy)) / 2);
      const p1 = { x: a.x + a.dx * pull, y: a.y + a.dy * pull };
      const p2 = { x: b.x + b.dx * pull, y: b.y + b.dy * pull };
      d = `M${a.x} ${a.y} C${p1.x} ${p1.y} ${p2.x} ${p2.y} ${b.x} ${b.y}`;
      const u = 1 - t;
      const on = (k: "x" | "y") =>
        u * u * u * a[k] + 3 * u * u * t * p1[k] + 3 * u * t * t * p2[k] + t * t * t * b[k];
      at = { x: on("x"), y: on("y") };
    }
    c.raw(
      `<path d="${d}" fill="none" stroke="${c.p.faint}" stroke-width="1.2" marker-end="url(#${c.arrowId(c.p.faint)})"/>`,
    );
    if (e.label) {
      if (e.labelAt) at = { x: e.labelAt[0], y: e.labelAt[1] };
      labels.push({ ...at, s: c.t(e.label) });
    }
  }
  for (const n of Object.values(nodes)) {
    const t = c.p.tones[n.tone ?? "neutral"];
    const h = nodeHeight(n);
    c.rect(n.x - n.w / 2, n.y - h / 2, n.w, h, { fill: t.fill, stroke: t.stroke, rx: 6 });
    c.text(n.x, n.y + (n.sub ? -4 : 4.5), n.text, {
      size: 13,
      weight: 600,
      anchor: "middle",
      fill: t.text,
      maxWidth: n.w - 12,
    });
    if (n.sub) {
      c.text(n.x, n.y + 14, n.sub, { size: 11.5, anchor: "middle", fill: c.p.muted, maxWidth: n.w - 12 });
    }
  }
  // Last, so that no arrow crosses a label.
  for (const l of labels) {
    const w = textWidth(l.s, 11.5) + 12;
    if (l.x - w / 2 < 0 || l.x + w / 2 > c.width) c.warnings.push(`label outside (${c.locale}): "${l.s}"`);
    c.rect(l.x - w / 2, l.y - 10, w, 20, { fill: c.p.surface, stroke: c.p.line, rx: 4 });
    c.raw(
      `<text x="${l.x}" y="${l.y + 4}" font-family="${SANS}" font-size="11.5" text-anchor="middle" fill="${c.p.muted}">${esc(l.s)}</text>`,
    );
  }
}
