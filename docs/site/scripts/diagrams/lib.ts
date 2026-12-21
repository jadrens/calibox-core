// Shared primitives for the protocol diagrams in public/diagrams/.
// Every diagram is rendered 4×: {zh,en} × {light,dark}. Backgrounds are
// transparent so the figure inherits the page surface; colours follow the
// site palette (src/theme/ThemeRegistry.tsx).

export type Locale = "zh" | "en";
export type Mode = "light" | "dark";
export type Tone = "blue" | "green" | "amber" | "violet" | "red" | "neutral";

/** Localised string: plain string = same in both locales. */
export type L = string | { zh: string; en: string };

export interface Palette {
  text: string;
  muted: string;
  faint: string;
  line: string;
  surface: string;
  tones: Record<Tone, { stroke: string; fill: string; text: string }>;
}

const PALETTES: Record<Mode, Palette> = {
  light: {
    text: "#2f3644",
    muted: "#6d778a",
    faint: "#9aa3b2",
    line: "#d5dce8",
    surface: "#f7f9fc",
    tones: {
      blue: { stroke: "#7ba4d9", fill: "#edf3fb", text: "#3f6ea8" },
      green: { stroke: "#5fb894", fill: "#eaf6f0", text: "#2c7f5c" },
      amber: { stroke: "#d4a87a", fill: "#fbf3ea", text: "#99683a" },
      violet: { stroke: "#a993d8", fill: "#f3effb", text: "#6b52a8" },
      red: { stroke: "#e08a8a", fill: "#fcefef", text: "#b04545" },
      neutral: { stroke: "#c3ccda", fill: "#f4f6fa", text: "#3a4150" },
    },
  },
  dark: {
    text: "#e8e4df",
    muted: "#a9adb5",
    faint: "#7d828c",
    line: "#45474d",
    surface: "#232323",
    tones: {
      blue: { stroke: "#7d9cc6", fill: "#26303d", text: "#a9c3e6" },
      green: { stroke: "#4f9e7d", fill: "#22322b", text: "#86d0ad" },
      amber: { stroke: "#b89466", fill: "#352d22", text: "#dcbb8f" },
      violet: { stroke: "#9581c2", fill: "#2e2a3a", text: "#c3b2ea" },
      red: { stroke: "#c07070", fill: "#3a2626", text: "#eba6a6" },
      neutral: { stroke: "#55585f", fill: "#2c2d30", text: "#e8e4df" },
    },
  },
};

export const SANS = "Inter, 'PingFang SC', 'Noto Sans SC', system-ui, sans-serif";
export const MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";

export const esc = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Rough text width estimate, good enough for layout sanity checks. */
export function textWidth(s: string, size: number, mono = false): number {
  let w = 0;
  for (const ch of s) {
    const cjk = /[⺀-鿿＀-￯]/.test(ch);
    w += cjk ? size : mono ? size * 0.6 : size * 0.56;
  }
  return w;
}

export class Canvas {
  readonly p: Palette;
  private parts: string[] = [];
  readonly warnings: string[] = [];

  constructor(
    readonly locale: Locale,
    readonly mode: Mode,
    readonly width: number,
  ) {
    this.p = PALETTES[mode];
  }

  t(s: L): string {
    return typeof s === "string" ? s : s[this.locale];
  }

  raw(svg: string) {
    this.parts.push(svg);
  }

  text(
    x: number,
    y: number,
    s: L,
    o: {
      size?: number;
      weight?: number;
      fill?: string;
      mono?: boolean;
      anchor?: "start" | "middle" | "end";
      maxWidth?: number;
      italic?: boolean;
    } = {},
  ) {
    const str = this.t(s);
    const size = o.size ?? 13;
    if (o.maxWidth && textWidth(str, size, o.mono) > o.maxWidth) {
      this.warnings.push(`text overflow (${this.locale}): "${str}"`);
    }
    this.parts.push(
      `<text x="${r(x)}" y="${r(y)}" font-family="${o.mono ? MONO : SANS}" font-size="${size}"` +
        (o.weight ? ` font-weight="${o.weight}"` : "") +
        (o.italic ? ` font-style="italic"` : "") +
        ` text-anchor="${o.anchor ?? "start"}" fill="${o.fill ?? this.p.text}">${esc(str)}</text>`,
    );
  }

  rect(
    x: number,
    y: number,
    w: number,
    h: number,
    o: { fill?: string; stroke?: string; rx?: number; dash?: boolean; sw?: number } = {},
  ) {
    this.parts.push(
      `<rect x="${r(x)}" y="${r(y)}" width="${r(w)}" height="${r(h)}" rx="${o.rx ?? 6}"` +
        ` fill="${o.fill ?? "none"}" stroke="${o.stroke ?? "none"}" stroke-width="${o.sw ?? 1}"` +
        (o.dash ? ` stroke-dasharray="4 3"` : "") +
        `/>`,
    );
  }

  line(
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    o: { stroke?: string; dash?: boolean; sw?: number; arrow?: boolean } = {},
  ) {
    const stroke = o.stroke ?? this.p.line;
    this.parts.push(
      `<line x1="${r(x1)}" y1="${r(y1)}" x2="${r(x2)}" y2="${r(y2)}" stroke="${stroke}" stroke-width="${o.sw ?? 1}"` +
        (o.dash ? ` stroke-dasharray="4 3"` : "") +
        (o.arrow ? ` marker-end="url(#${this.arrowId(stroke)})"` : "") +
        `/>`,
    );
  }

  path(d: string, o: { stroke?: string; fill?: string; dash?: boolean; sw?: number } = {}) {
    this.parts.push(
      `<path d="${d}" fill="${o.fill ?? "none"}" stroke="${o.stroke ?? this.p.line}" stroke-width="${o.sw ?? 1}"` +
        (o.dash ? ` stroke-dasharray="4 3"` : "") +
        `/>`,
    );
  }

  private arrows = new Map<string, string>();
  arrowId(color: string): string {
    let id = this.arrows.get(color);
    if (!id) {
      id = `a${this.arrows.size}`;
      this.arrows.set(color, id);
    }
    return id;
  }

  render(height: number, label: string): string {
    const defs = [...this.arrows]
      .map(
        ([color, id]) =>
          `<marker id="${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9 z" fill="${color}"/></marker>`,
      )
      .join("");
    return (
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${this.width} ${r(height)}" width="${this.width}" height="${r(height)}" role="img" aria-label="${esc(label)}">\n` +
      (defs ? `<defs>${defs}</defs>\n` : "") +
      this.parts.join("\n") +
      `\n</svg>\n`
    );
  }
}

const r = (n: number) => Math.round(n * 10) / 10;

// ─── Higher-level primitives ────────────────────────────────────────────────

/** Section heading: small uppercase-ish label with a hairline rule. */
export function section(c: Canvas, x: number, y: number, w: number, label: L, tone: Tone = "neutral") {
  const t = c.p.tones[tone];
  c.text(x, y, label, { size: 13, weight: 650, fill: tone === "neutral" ? c.p.muted : t.text });
  const lw = textWidth(c.t(label), 13) + 12;
  c.line(x + lw, y - 4.5, x + w, y - 4.5, { stroke: c.p.line });
}

export interface Field {
  name: L;
  /** Secondary line inside the cell (size / meaning). */
  sub?: L;
  /** Layout weight; defaults to 1. */
  w?: number;
  tone?: Tone;
  /** Optional / conditional field: dashed outline. */
  optional?: boolean;
  mono?: boolean;
}

export interface Cell {
  x: number;
  w: number;
}

/**
 * Contiguous packet row: one outer outline, hairline dividers between fields.
 * Returns the x/w of every cell so callers can draw zoom guides.
 */
export function packetRow(
  c: Canvas,
  x: number,
  y: number,
  w: number,
  h: number,
  fields: Field[],
  o: { ticks?: string[] } = {},
): Cell[] {
  const total = fields.reduce((s, f) => s + (f.w ?? 1), 0);
  const cells: Cell[] = [];
  let cx = x;
  for (const f of fields) {
    const fw = (w * (f.w ?? 1)) / total;
    cells.push({ x: cx, w: fw });
    cx += fw;
  }
  // fills
  fields.forEach((f, i) => {
    const t = c.p.tones[f.tone ?? "neutral"];
    const { x: fx, w: fw } = cells[i];
    const first = i === 0;
    const last = i === fields.length - 1;
    // square inner corners, rounded outer corners
    c.path(roundedCell(fx, y, fw, h, first ? 6 : 0, last ? 6 : 0), {
      fill: t.fill,
      stroke: "none",
    });
    if (f.optional) {
      c.rect(fx + 3, y + 3, fw - 6, h - 6, { stroke: t.stroke, dash: true, rx: 4 });
    }
  });
  // outline + dividers
  c.rect(x, y, w, h, { stroke: c.p.tones.neutral.stroke, rx: 6 });
  for (let i = 1; i < cells.length; i++) {
    c.line(cells[i].x, y, cells[i].x, y + h, { stroke: c.p.tones.neutral.stroke });
  }
  // labels
  fields.forEach((f, i) => {
    const t = c.p.tones[f.tone ?? "neutral"];
    const { x: fx, w: fw } = cells[i];
    const mid = fx + fw / 2;
    const hasSub = f.sub !== undefined;
    c.text(mid, y + (hasSub ? h / 2 - 2 : h / 2 + 5), f.name, {
      size: 13.5,
      weight: 600,
      mono: f.mono ?? true,
      anchor: "middle",
      fill: t.text,
      maxWidth: fw - 8,
    });
    if (hasSub) {
      c.text(mid, y + h / 2 + 15, f.sub!, {
        size: 12,
        anchor: "middle",
        fill: c.p.muted,
        maxWidth: fw - 8,
      });
    }
  });
  // offset ticks above boundaries
  if (o.ticks) {
    const xs = [x, ...cells.slice(1).map((cl) => cl.x), x + w];
    o.ticks.forEach((tk, i) => {
      if (!tk) return;
      const tx = xs[i];
      c.line(tx, y - 5, tx, y, { stroke: c.p.faint });
      c.text(tx, y - 9, tk, {
        size: 11,
        mono: true,
        fill: c.p.faint,
        anchor: i === 0 ? "start" : i === xs.length - 1 ? "end" : "middle",
      });
    });
  }
  return cells;
}

function roundedCell(x: number, y: number, w: number, h: number, rl: number, rr: number): string {
  return [
    `M${r(x + rl)} ${r(y)}`,
    `H${r(x + w - rr)}`,
    rr ? `Q${r(x + w)} ${r(y)} ${r(x + w)} ${r(y + rr)}` : "",
    `V${r(y + h - rr)}`,
    rr ? `Q${r(x + w)} ${r(y + h)} ${r(x + w - rr)} ${r(y + h)}` : "",
    `H${r(x + rl)}`,
    rl ? `Q${r(x)} ${r(y + h)} ${r(x)} ${r(y + h - rl)}` : "",
    `V${r(y + rl)}`,
    rl ? `Q${r(x)} ${r(y)} ${r(x + rl)} ${r(y)}` : "",
    "Z",
  ].join(" ");
}

/** Dashed trapezoid guides showing that `from` (on an upper row) expands into a lower row. */
export function zoom(c: Canvas, from: Cell, fromY: number, toX: number, toW: number, toY: number) {
  c.path(
    `M${r(from.x)} ${r(fromY)} L${r(toX)} ${r(toY)} M${r(from.x + from.w)} ${r(fromY)} L${r(toX + toW)} ${r(toY)}`,
    { stroke: c.p.faint, dash: true },
  );
}

/** Card with a mono title, accent bar on the left, and short body lines. */
export function card(
  c: Canvas,
  x: number,
  y: number,
  w: number,
  h: number,
  title: L,
  lines: L[],
  tone: Tone = "neutral",
  o: { mono?: boolean } = {},
) {
  const t = c.p.tones[tone];
  c.rect(x, y, w, h, { fill: c.p.surface, stroke: c.p.line, rx: 8 });
  c.path(`M${x + 8} ${y} H${x + w - 8}`, { stroke: t.stroke, sw: 3 });
  c.text(x + 16, y + 28, title, {
    size: 14,
    weight: 650,
    mono: o.mono ?? true,
    fill: t.text,
    maxWidth: w - 32,
  });
  lines.forEach((ln, i) => {
    c.text(x + 16, y + 52 + i * 20, ln, {
      size: 12.5,
      fill: i === 0 ? c.p.text : c.p.muted,
      maxWidth: w - 32,
    });
  });
}

/** Small key/value legend row: coloured swatch + label. */
export function legend(c: Canvas, x: number, y: number, items: { tone: Tone; label: L; dashed?: boolean }[]) {
  let cx = x;
  for (const it of items) {
    const t = c.p.tones[it.tone];
    c.rect(cx, y - 10, 14, 12, { fill: t.fill, stroke: t.stroke, rx: 3, dash: it.dashed });
    c.text(cx + 20, y, it.label, { size: 12, fill: c.p.muted });
    cx += 20 + textWidth(c.t(it.label), 12) + 22;
  }
}

// ─── Diagram registry ──────────────────────────────────────────────────────

export interface Diagram {
  name: string;
  label: L;
  width?: number;
  /** Draws onto the canvas and returns the final height. */
  draw(c: Canvas): number;
}
