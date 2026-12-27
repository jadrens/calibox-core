import type { Canvas, Diagram, L, Tone } from "./lib";

/** The ECH payload that the application sends, and the one that goes out. */
const dirtlsGrease: Diagram = {
  name: "dirtls-grease",
  label: { zh: "ECH 载荷长度的变化", en: "How the size of the ECH payload changes" },
  draw(c: Canvas) {
    const scale = 1.12;
    const left = 0;
    const right = 400;
    const h = 34;
    const box = (x: number, y: number, bytes: number, name: L, tone: Tone) => {
      const t = c.p.tones[tone];
      const w = bytes * scale;
      c.rect(x, y, w, h, { fill: t.fill, stroke: t.stroke, rx: 4 });
      c.text(x + w / 2, y + h / 2 + 4.5, name, { size: 12, weight: 600, anchor: "middle", fill: t.text, maxWidth: w - 4 });
    };
    c.text(left, 14, { zh: "Chrome 发出的 ECH 载荷", en: "ECH payload from Chrome" }, { size: 13, weight: 650 });
    c.text(right, 14, { zh: "线路上看到的 ECH 载荷", en: "ECH payload on the line" }, { size: 13, weight: 650 });
    let y = 30;
    for (const size of [144, 176, 208, 240]) {
      const share: L = { zh: `${size} 字节 · 25%`, en: `${size} bytes · 25%` };
      box(left, y, size, share, "neutral");
      const reality = size === 240;
      const stroke = c.p.tones[reality ? "amber" : "violet"].stroke;
      c.line(left + size * scale + 8, y + h / 2, right - 8, y + h / 2, { stroke, sw: 1.5, arrow: true });
      if (reality) {
        box(right, y, 144, { zh: "GREASE 144", en: "GREASE 144" }, "amber");
        c.text(right + 144 * scale + 12, y + h / 2 + 4.5, { zh: "144 字节 · 改用 REALITY", en: "144 bytes · by REALITY" }, { size: 12, fill: c.p.muted, maxWidth: 180 });
      } else {
        box(right, y, 32, "32", "violet");
        box(right + 32 * scale, y, size, { zh: `原有的 ${size}`, en: `original ${size}` }, "neutral");
        c.text(right + (size + 32) * scale + 12, y + h / 2 + 4.5, { zh: `${size + 32} 字节`, en: `${size + 32} bytes` }, { size: 12, fill: c.p.muted, maxWidth: 80 });
      }
      y += h + 14;
    }
    c.text(left, y + 8, { zh: "两边都是 144、176、208、240 四种长度，各占四分之一。", en: "Both sides have the four sizes 144, 176, 208 and 240, a quarter of the time each." }, { size: 12, fill: c.p.muted, maxWidth: c.width });
    return y + 16;
  },
};

export default dirtlsGrease;
