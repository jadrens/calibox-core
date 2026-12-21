// Helpers shared by packet/encapsulation diagrams.
import { type Canvas, type L, type Tone } from "./lib";

export const LABEL_W = 116;

/** Two-line row label in the left column, vertically centred on a row of height h. */
export function rowLabel(c: Canvas, y: number, h: number, title: L, sub?: L) {
  if (sub === undefined) {
    c.text(0, y + h / 2 + 5, title, { size: 13, weight: 650, maxWidth: LABEL_W - 8 });
    return;
  }
  c.text(0, y + h / 2 - 2, title, { size: 13, weight: 650, maxWidth: LABEL_W - 8 });
  c.text(0, y + h / 2 + 15, sub, { size: 12, fill: c.p.muted, maxWidth: LABEL_W - 8 });
}

export interface ListRow {
  name: L;
  tone: Tone;
  a: L;
  b?: L;
  mono?: boolean;
}

/** Bordered list of slim rows: accent tick · name · description · right-aligned note. */
export function rowList(
  c: Canvas,
  x: number,
  y: number,
  w: number,
  rows: ListRow[],
  o: { nameW?: number; rh?: number; aMax?: number; bMax?: number } = {},
): number {
  const rh = o.rh ?? 34;
  const nameW = o.nameW ?? 146;
  c.rect(x, y, w, rh * rows.length, { fill: c.p.surface, stroke: c.p.line, rx: 8 });
  rows.forEach((row, i) => {
    const ry = y + i * rh;
    const t = c.p.tones[row.tone];
    if (i > 0) c.line(x, ry, x + w, ry, { stroke: c.p.line });
    c.rect(x + 12, ry + 11, 4, 12, { fill: t.stroke, rx: 2 });
    c.text(x + 26, ry + 22, row.name, {
      size: 13,
      weight: 650,
      mono: row.mono ?? true,
      fill: t.text,
      maxWidth: nameW - 30,
    });
    c.text(x + nameW, ry + 22, row.a, { size: 12.5, maxWidth: o.aMax ?? 260 });
    if (row.b) {
      c.text(x + w - 14, ry + 22, row.b, {
        size: 12.5,
        fill: c.p.muted,
        anchor: "end",
        maxWidth: o.bMax ?? 200,
      });
    }
  });
  return y + rh * rows.length;
}

/** Muted footnote lines; returns y after the last line. */
export function notes(c: Canvas, x: number, y: number, w: number, lines: L[]): number {
  lines.forEach((ln, i) => c.text(x, y + i * 18, ln, { size: 12, fill: c.p.muted, maxWidth: w }));
  return y + (lines.length - 1) * 18;
}
