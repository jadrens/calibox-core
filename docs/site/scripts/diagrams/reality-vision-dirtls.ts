import { GUTTER, band, laneHeaders, lifelines, msg, phase } from "./_seq";
import { type Canvas, type Diagram, type L, type Tone } from "./lib";

/** Name of a protocol and what it does, with a line above unless it is the first. */
function title(c: Canvas, y: number, name: string, what: L): number {
  if (y > 0) {
    c.line(0, y, c.width, y, { stroke: c.p.line });
    y += 30;
  } else {
    y = 16;
  }
  c.text(0, y, name, { size: 16, weight: 700 });
  c.text(GUTTER, y, what, { size: 13, fill: c.p.muted, maxWidth: c.width - GUTTER });
  return y + 18;
}

function box(c: Canvas, x: number, y: number, w: number, h: number, name: L, tone: Tone, dash = false) {
  const t = c.p.tones[tone];
  c.rect(x, y, w, h, { fill: t.fill, stroke: t.stroke, rx: 4, dash });
  c.text(x + w / 2, y + h / 2 + 4.5, name, { size: 12, weight: 600, anchor: "middle", fill: t.text, maxWidth: w - 6 });
}

/** A brace below x1..x2 with a name. */
function brace(c: Canvas, x1: number, x2: number, y: number, name: L, sub: L, tone: Tone) {
  const t = c.p.tones[tone];
  const mid = (x1 + x2) / 2;
  c.raw(
    `<path d="M${x1} ${y} q0 10 10 10 H${mid - 8} q8 0 8 8 q0 -8 8 -8 H${x2 - 10} q10 0 10 -10" fill="none" stroke="${t.stroke}" stroke-width="1.4"/>`,
  );
  c.text(mid, y + 36, name, { size: 13, weight: 650, anchor: "middle", fill: t.text, maxWidth: x2 - x1 });
  c.text(mid, y + 53, sub, { size: 12, anchor: "middle", fill: c.p.muted, maxWidth: x2 - x1 });
}

function reality(c: Canvas, y: number): number {
  const [client, server, target] = [196, 438, 680];
  const lanes = [
    { x: client, title: { zh: "客户端", en: "Client" }, tone: "blue" as const },
    { x: server, title: { zh: "REALITY 服务端", en: "REALITY server" }, tone: "amber" as const },
    { x: target, title: { zh: "真实网站", en: "Real website" }, sub: "target" },
  ];
  const top = laneHeaders(c, lanes, y);
  const good = top + 62;
  const bad = good + 158;
  const end = bad + 102;
  band(c, good, 146, "green");
  band(c, bad, 102, "amber");
  lifelines(c, lanes, top, end);
  msg(c, client, server, top + 26, "ClientHello", { sub: { zh: "SNI 是真实网站的域名", en: "SNI: name of the website" } });

  phase(c, good, good + 146, { zh: "认证通过", en: "Valid client" }, { zh: "借用握手", en: "borrows it" }, "green");
  msg(c, server, target, good + 26, { zh: "请求一次握手", en: "Asks for a handshake" }, { tone: "green" });
  msg(c, target, server, good + 62, { zh: "ServerHello、证书…", en: "ServerHello, certificate…" }, { tone: "green", sub: { zh: "缓存这份应答的结构", en: "its structure is cached" } });
  msg(c, server, client, good + 112, { zh: "结构相同的握手", en: "Handshake of the same structure" }, { tone: "green", sub: { zh: "密钥属于 REALITY", en: "with the keys of REALITY" } });

  phase(c, bad, bad + 102, { zh: "认证失败", en: "Not valid" }, { zh: "转发握手", en: "forwards it" }, "amber");
  msg(c, server, target, bad + 28, { zh: "原样转发 ClientHello", en: "ClientHello, unchanged" }, { tone: "amber" });
  msg(c, target, client, bad + 68, { zh: "真实网站的握手和证书", en: "Handshake and certificate of the real website" }, { tone: "amber", sub: { zh: "探测者看到的就是真实网站", en: "a prober sees the real website" } });
  return end + 22;
}

function vision(c: Canvas, y: number): number {
  const cut = 520;
  const right = c.width;
  const h = 104;
  const outer = c.p.tones.amber;
  const packet = c.p.tones.violet;
  y += 26;
  // Two outer TLS records, each with a VLESS packet inside.
  for (const [x, w] of [[0, 262], [270, cut - 270]] as const) {
    c.rect(x, y, w, h, { fill: outer.fill, stroke: outer.stroke, rx: 4 });
    c.text(x + 30, y + h / 2 - 3, { zh: "外层", en: "Outer" }, { size: 12, weight: 600, anchor: "middle", fill: outer.text });
    c.text(x + 30, y + h / 2 + 13, "TLS", { size: 12, weight: 600, anchor: "middle", fill: outer.text });
    c.rect(x + 60, y + 8, w - 60, h - 16, { fill: packet.fill, stroke: packet.stroke, rx: 4 });
    c.text(x + 70, y + 25, { zh: "VLESS 包", en: "VLESS packet" }, { size: 12, weight: 600, fill: packet.text });
  }
  const iy = y + 34;
  const ih = h - 50;
  box(c, 68, iy, 112, ih, { zh: "内层 TLS 握手", en: "Inner handshake" }, "blue");
  box(c, 184, iy, 70, ih, { zh: "填充", en: "Padding" }, "neutral", true);
  box(c, 338, iy, cut - 338, ih, { zh: "完整的内层 TLS 记录", en: "Whole inner TLS record" }, "blue");
  const half = (right - cut - 12) / 2;
  box(c, cut + 6, iy, half, ih, { zh: "内层 TLS 记录", en: "Inner record" }, "blue");
  box(c, cut + 12 + half, iy, half, ih, { zh: "内层 TLS 记录", en: "Inner record" }, "blue");

  const red = c.p.tones.red;
  c.line(cut + 3, y - 8, cut + 3, y + h + 8, { stroke: red.stroke, dash: true, sw: 1.6 });
  c.text(cut + 3, y - 14, { zh: "命令 2：在记录边界切换到直通", en: "Command 2: goes direct at a record boundary" }, { size: 12.5, weight: 650, anchor: "middle", fill: red.text });

  brace(c, 0, cut - 6, y + h + 14, { zh: "外层 TLS，里面是 VLESS 包", en: "Outer TLS with VLESS packets inside" }, { zh: "填充让内层握手的包长不可识别", en: "padding hides the sizes of the inner handshake" }, "amber");
  brace(c, cut + 12, right, y + h + 14, { zh: "直通", en: "Direct" }, { zh: "没有外层 TLS，不再加密", en: "not encrypted again" }, "blue");
  return y + h + 14 + 75;
}

function dirtls(c: Canvas, y: number): number {
  const w = 196;
  const gap = (c.width - 3 * w) / 2;
  const h = 122;
  const site: L = { zh: "SNI：真实网站", en: "SNI: real website" };
  const ech: L = { zh: "ECH：应用原有的", en: "ECH: from the app" };
  const cards: { name: L; sub: L; tone: Tone }[] = [
    { name: { zh: "应用发出的", en: "Sent by the app" }, sub: "ClientHello · TLS 1.3", tone: "blue" },
    { name: { zh: "线路上看到的", en: "Seen on the line" }, sub: "ClientHello · TLS 1.3", tone: "amber" },
    { name: { zh: "网站收到的", en: "Received by the website" }, sub: "ClientHello · TLS 1.3", tone: "blue" },
  ];
  cards.forEach(({ name, sub, tone }, i) => {
    const x = i * (w + gap);
    const t = c.p.tones[tone];
    c.rect(x, y, w, h, { fill: t.fill, stroke: t.stroke, rx: 7 });
    c.text(x + 12, y + 20, name, { size: 13, weight: 650, fill: t.text, maxWidth: w - 20 });
    c.text(x + 12, y + 37, sub, { size: 11.5, fill: c.p.muted, maxWidth: w - 20 });
    if (i === 1) {
      box(c, x + 10, y + 48, w - 20, 28, { zh: "SNI：伪装域名", en: "SNI: cover name" }, "amber");
      box(c, x + 10, y + 82, 96, 28, { zh: "真实目标", en: "Real target" }, "violet");
      box(c, x + 110, y + 82, w - 120, 28, { zh: "原有 ECH", en: "App's ECH" }, "neutral");
    } else {
      box(c, x + 10, y + 48, w - 20, 28, site, "blue");
      box(c, x + 10, y + 82, w - 20, 28, ech, "neutral");
    }
  });
  const swaps: [L, L][] = [
    [{ zh: "调包", en: "Swaps" }, { zh: "客户端", en: "client" }],
    [{ zh: "还原", en: "Restores" }, { zh: "服务端", en: "server" }],
  ];
  swaps.forEach(([name, sub], i) => {
    const x = w + i * (w + gap);
    const mid = x + gap / 2;
    c.line(x + 6, y + h / 2, x + gap - 6, y + h / 2, { stroke: c.p.tones.violet.stroke, sw: 1.6, arrow: true });
    c.text(mid, y + h / 2 - 9, name, { size: 13, weight: 650, anchor: "middle", fill: c.p.tones.violet.text, maxWidth: gap });
    c.text(mid, y + h / 2 + 19, sub, { size: 12, anchor: "middle", fill: c.p.muted, maxWidth: gap });
  });
  y += h + 20;
  c.text(c.width / 2, y, { zh: "真实目标加密后放在 ECH 中，看起来与 GREASE 的随机数据相同", en: "The real target is encrypted in ECH and looks like the random data of GREASE" }, { size: 12, anchor: "middle", fill: c.p.muted, maxWidth: c.width });
  y += 16;
  box(c, 0, y, c.width, 36, { zh: "ServerHello 和之后的数据直接透传：应用与网站之间始终是同一条 TLS 连接", en: "ServerHello and all data pass through: one TLS connection from the app to the website" }, "green");
  return y + 40;
}

const diagram: Diagram = {
  name: "reality-vision-dirtls",
  label: { zh: "REALITY、Vision 和 DirTLS 的区别", en: "How REALITY, Vision and DirTLS differ" },
  draw(c) {
    let y = title(c, 0, "REALITY", { zh: "借用真实网站的握手", en: "borrows the handshake of a real website" });
    y = reality(c, y);
    y = title(c, y, "Vision", { zh: "隐藏内层握手，然后直通", en: "hides the inner handshake, then goes direct" });
    y = vision(c, y);
    y = title(c, y, "DirTLS", { zh: "在中途调包 ClientHello", en: "swaps the ClientHello on the way" });
    return dirtls(c, y);
  },
};

export default diagram;
