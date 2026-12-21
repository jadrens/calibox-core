// Layer-stack helpers shared by dirtls-layers and ss-transport-uot.
import { type Canvas, type L, type Tone } from "./lib";

export const LABEL_W = 116;

/** Left-column row label (title + muted sub), vertically centred on a band. */
export function rowLabel(c: Canvas, y: number, h: number, title: L, sub?: L) {
  if (sub === undefined) {
    c.text(0, y + h / 2 + 5, title, { size: 13, weight: 650, maxWidth: LABEL_W - 8 });
    return;
  }
  c.text(0, y + h / 2 - 2, title, { size: 13, weight: 650, maxWidth: LABEL_W - 8 });
  c.text(0, y + h / 2 + 15, sub, { size: 12, fill: c.p.muted, maxWidth: LABEL_W - 8 });
}

/** Full-width tinted band: mono title on the left, short detail on the right. */
export function band(
  c: Canvas,
  x: number,
  y: number,
  w: number,
  h: number,
  title: L,
  detail: L,
  tone: Tone,
  o: { dashed?: boolean; titleW?: number } = {},
) {
  const t = c.p.tones[tone];
  c.rect(x, y, w, h, { fill: t.fill, stroke: t.stroke, rx: 6, dash: o.dashed });
  const tw = o.titleW ?? 200;
  c.text(x + 14, y + h / 2 + 5, title, {
    size: 13.5,
    weight: 600,
    mono: true,
    fill: t.text,
    maxWidth: tw - 20,
  });
  c.text(x + tw, y + h / 2 + 4.5, detail, { size: 12.5, fill: c.p.muted, maxWidth: w - tw - 12 });
}

export interface Chip {
  name: string;
  sub: L;
  tone?: Tone;
  /** Number of grid columns this chip spans (default 1). */
  span?: number;
}

/** Grid of transport.type chips: mono name + muted sub. Returns grid height. */
export function chipGrid(
  c: Canvas,
  x: number,
  y: number,
  w: number,
  cols: number,
  chips: Chip[],
  o: { h?: number; gap?: number } = {},
): number {
  const h = o.h ?? 48;
  const gap = o.gap ?? 8;
  const unit = (w - gap * (cols - 1)) / cols;
  let slot = 0;
  chips.forEach((ch) => {
    const span = ch.span ?? 1;
    if ((slot % cols) + span > cols) slot += cols - (slot % cols);
    const cx = x + (slot % cols) * (unit + gap);
    const cy = y + Math.floor(slot / cols) * (h + gap);
    const cw = unit * span + gap * (span - 1);
    slot += span;
    const t = c.p.tones[ch.tone ?? "neutral"];
    c.rect(cx, cy, cw, h, { fill: c.p.surface, stroke: c.p.line, rx: 6 });
    c.rect(cx, cy + 10, 3, h - 20, { fill: t.stroke, rx: 1.5 });
    c.text(cx + 14, cy + h / 2 - 3, ch.name, {
      size: 13,
      weight: 600,
      mono: true,
      fill: t.text,
      maxWidth: cw - 22,
    });
    c.text(cx + 14, cy + h / 2 + 14, ch.sub, { size: 12, fill: c.p.muted, maxWidth: cw - 22 });
  });
  const rows = Math.ceil(slot / cols);
  return rows * h + (rows - 1) * gap;
}
