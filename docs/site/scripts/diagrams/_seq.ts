// Sequence-diagram helpers shared by *-lifecycle / *-handshake diagrams.
import { textWidth, type Canvas, type L, type Tone } from "./lib";

/** Left gutter reserved for phase labels (matches adtp-wire row labels). */
export const GUTTER = 116;

export interface Lane {
  x: number;
  title: L;
  sub?: L;
  tone?: Tone;
}

/** Header chips for each lane. Returns the y where lifelines start. */
export function laneHeaders(c: Canvas, lanes: Lane[], y: number, w = 140): number {
  const h = 46;
  for (const ln of lanes) {
    const t = c.p.tones[ln.tone ?? "neutral"];
    c.rect(ln.x - w / 2, y, w, h, { fill: t.fill, stroke: t.stroke, rx: 8 });
    c.text(ln.x, y + (ln.sub ? 20 : 28), ln.title, {
      size: 13.5,
      weight: 650,
      anchor: "middle",
      fill: t.text,
      maxWidth: w - 12,
    });
    if (ln.sub) {
      c.text(ln.x, y + 37, ln.sub, { size: 12, anchor: "middle", fill: c.p.muted, maxWidth: w - 12 });
    }
  }
  return y + h;
}

export function lifelines(c: Canvas, lanes: Lane[], y1: number, y2: number) {
  for (const ln of lanes) c.line(ln.x, y1, ln.x, y2, { stroke: c.p.line, dash: true });
}

/**
 * Horizontal message arrow from x1 to x2 at y, label above, optional sub below.
 * Returns the vertical space consumed.
 */
export function msg(
  c: Canvas,
  x1: number,
  x2: number,
  y: number,
  label: L,
  o: { sub?: L; tone?: Tone; dash?: boolean; mono?: boolean } = {},
): number {
  const t = c.p.tones[o.tone ?? "neutral"];
  const stroke = o.tone && o.tone !== "neutral" ? t.stroke : c.p.muted;
  const pad = 4;
  const dir = x2 > x1 ? 1 : -1;
  c.line(x1 + dir * pad, y, x2 - dir * pad, y, { stroke, dash: o.dash, sw: 1.4, arrow: true });
  const mid = (x1 + x2) / 2;
  const span = Math.abs(x2 - x1) - 16;
  c.text(mid, y - 7, label, {
    size: 12.5,
    weight: 550,
    anchor: "middle",
    mono: o.mono,
    fill: o.tone && o.tone !== "neutral" ? t.text : c.p.text,
    maxWidth: span,
  });
  if (o.sub) {
    c.text(mid, y + 16, o.sub, { size: 12, anchor: "middle", fill: c.p.muted, maxWidth: span });
    return 50;
  }
  return 38;
}

/** Phase label in the left gutter with a tone bar spanning y1..y2. */
export function phase(c: Canvas, y1: number, y2: number, title: L, sub: L | undefined, tone: Tone = "neutral") {
  const t = c.p.tones[tone];
  c.rect(GUTTER - 14, y1, 3, y2 - y1, { fill: t.stroke, rx: 1.5 });
  const mid = (y1 + y2) / 2;
  c.text(0, mid + (sub ? -2 : 4), title, { size: 13, weight: 650, fill: t.text, maxWidth: GUTTER - 22 });
  if (sub) c.text(0, mid + 15, sub, { size: 12, fill: c.p.muted, maxWidth: GUTTER - 22 });
}

/** Light background band behind a group of messages. */
export function band(c: Canvas, y: number, h: number, tone: Tone) {
  const t = c.p.tones[tone];
  c.rect(GUTTER - 6, y, c.width - GUTTER + 6, h, { fill: t.fill, rx: 8 });
}

/** Small chip sitting on a lifeline (state / check annotation). */
export function chip(c: Canvas, x: number, y: number, label: L, tone: Tone = "neutral") {
  const t = c.p.tones[tone];
  const w = textWidth(c.t(label), 12) + 18;
  c.rect(x - w / 2, y - 13, w, 20, { fill: t.fill, stroke: t.stroke, rx: 10 });
  c.text(x, y + 1, label, { size: 12, anchor: "middle", fill: t.text });
}

/** Note card: accent bar on the left, title, bullet lines. Returns its height. */
export function noteCard(
  c: Canvas,
  x: number,
  y: number,
  w: number,
  title: L,
  lines: L[],
  tone: Tone = "neutral",
  o: { minH?: number } = {},
): number {
  const t = c.p.tones[tone];
  const h = Math.max(o.minH ?? 0, 44 + lines.length * 20);
  c.rect(x, y, w, h, { fill: c.p.surface, stroke: c.p.line, rx: 8 });
  c.rect(x, y + 10, 3, h - 20, { fill: t.stroke, rx: 1.5 });
  c.text(x + 16, y + 25, title, { size: 13, weight: 650, mono: true, fill: t.text, maxWidth: w - 28 });
  lines.forEach((ln, i) => {
    const ly = y + 48 + i * 20;
    c.rect(x + 17, ly - 5, 4, 4, { fill: c.p.faint, rx: 2 });
    c.text(x + 28, ly, ln, { size: 12.5, fill: c.p.text, maxWidth: w - 40 });
  });
  return h;
}

/** Two note cards side by side. Returns the shared height. */
export function noteCards2(
  c: Canvas,
  y: number,
  a: { title: L; lines: L[]; tone: Tone },
  b: { title: L; lines: L[]; tone: Tone },
  x = 0,
): number {
  const gap = 14;
  const w = (c.width - x - gap) / 2;
  const minH = 44 + Math.max(a.lines.length, b.lines.length) * 20;
  noteCard(c, x, y, w, a.title, a.lines, a.tone, { minH });
  noteCard(c, x + w + gap, y, w, b.title, b.lines, b.tone, { minH });
  return minH;
}

/** Section caption with hairline, full width from x. */
export function caption(c: Canvas, x: number, y: number, label: L) {
  c.text(x, y, label, { size: 13, weight: 650, fill: c.p.muted });
  const lw = textWidth(c.t(label), 13) + 12;
  c.line(x + lw, y - 4.5, c.width, y - 4.5, { stroke: c.p.line });
}
