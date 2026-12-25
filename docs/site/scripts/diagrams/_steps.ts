// Numbered steps from top to bottom, in phases, with exits and asides to the right.
import { GUTTER, phase } from "./_seq";
import type { Canvas, L, Tone } from "./lib";

export interface Step {
  title: L;
  sub?: L;
  tone?: Tone;
  /** Only happens in some cases: dashed border. */
  optional?: boolean;
  /** Where it can end early. */
  exit?: { title: L; sub?: L; tone?: Tone };
  /** Something it uses and comes back from. */
  aside?: { title: L; sub?: L };
}

export interface Phase {
  title: L;
  sub?: L;
  tone: Tone;
  steps: Step[];
}

const H = 52;
const GAP = 20;
const PHASE_GAP = 34;
const MAIN_W = 372;
const EXIT_W = 212;
/** Centre of the column of steps. */
export const STEPS_X = GUTTER + MAIN_W / 2;

function box(c: Canvas, x: number, y: number, w: number, s: Pick<Step, "title" | "sub" | "tone" | "optional">, no?: number) {
  const t = c.p.tones[s.tone ?? "neutral"];
  c.rect(x, y, w, H, { fill: t.fill, stroke: t.stroke, rx: 7, dash: s.optional });
  const left = x + (no ? 44 : 14);
  if (no) {
    c.raw(`<circle cx="${x + 23}" cy="${y + H / 2}" r="12" fill="${c.p.surface}" stroke="${t.stroke}"/>`);
    c.text(x + 23, y + H / 2 + 4.5, String(no), { size: 12, weight: 650, anchor: "middle", fill: t.text });
  }
  const room = w - (left - x) - 8;
  c.text(left, y + (s.sub ? 22 : 31), s.title, { size: 13, weight: 600, fill: t.text, maxWidth: room });
  if (s.sub) c.text(left, y + 40, s.sub, { size: 12, fill: c.p.muted, maxWidth: room });
}

/** Draws the phases and returns the y below the last step. */
export function steps(c: Canvas, y: number, phases: Phase[]): number {
  let no = 0;
  for (const p of phases) {
    const top = y;
    for (const s of p.steps) {
      if (no) {
        const gap = s === p.steps[0] ? PHASE_GAP : GAP;
        c.line(STEPS_X, y - gap, STEPS_X, y - 2, { stroke: c.p.faint, sw: 1.2, arrow: true });
      }
      no++;
      box(c, GUTTER, y, MAIN_W, { ...s, tone: s.tone ?? p.tone }, no);
      if (s.exit) {
        const x = c.width - EXIT_W;
        c.line(GUTTER + MAIN_W, y + H / 2, x - 2, y + H / 2, { stroke: c.p.faint, sw: 1.2, arrow: true });
        box(c, x, y, EXIT_W, { ...s.exit, tone: s.exit.tone ?? "red" });
      }
      if (s.aside) {
        const x = c.width - EXIT_W;
        c.line(GUTTER + MAIN_W, y + H / 2, x, y + H / 2, { stroke: c.p.faint, sw: 1.2, dash: true });
        box(c, x, y, EXIT_W, { ...s.aside, optional: true });
      }
      y += H + GAP;
    }
    phase(c, top, y - GAP, p.title, p.sub, p.tone);
    y += PHASE_GAP - GAP;
  }
  return y - PHASE_GAP;
}
