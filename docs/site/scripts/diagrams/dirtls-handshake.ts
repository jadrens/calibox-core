import type { Diagram, L, Tone } from "./lib";
import { GUTTER, band, laneHeaders, lifelines, msg, phase, type Lane } from "./_seq";

interface M {
  from: Lane;
  to: Lane;
  label: L;
  sub?: L;
  tone?: Tone;
  dash?: boolean;
}

interface Group {
  title: L;
  sub?: L;
  tone: Tone;
  msgs: M[];
  banded?: boolean;
}

const dirtlsHandshake: Diagram = {
  name: "dirtls-handshake",
  label: { zh: "DirTLS / REALITY / UpgradeTag 三路径握手", en: "DirTLS REALITY UpgradeTag 3-path handshake" },
  draw(c) {
    const cw = 132;
    const client: Lane = { x: GUTTER + 70, title: "Client", sub: { zh: "应用 ClientHello", en: "app ClientHello" }, tone: "blue" };
    const origin: Lane = { x: c.width - cw / 2 - 2, title: { zh: "源站 / target", en: "Origin / target" }, tone: "neutral" };
    const server: Lane = {
      x: (client.x + origin.x) / 2,
      title: "DirTLS Server",
      sub: { zh: "校验 splice-secret", en: "splice-secret" },
      tone: "green",
    };
    const lanes = [client, server, origin];

    const groups: Group[] = [
      {
        title: "ClientHello",
        sub: { zh: "≤ 350 ms", en: "≤ 350 ms" },
        tone: "neutral",
        msgs: [
          { from: client, to: server, label: "ClientHello", sub: "splice-secret" },
          { from: server, to: origin, label: "ClientHello", sub: { zh: "转发至源站", en: "forwarded" } },
        ],
      },
      {
        title: { zh: "路径 A", en: "Path A" },
        sub: "TLS 1.3",
        tone: "green",
        banded: true,
        msgs: [
          { from: origin, to: server, label: "ServerHello", sub: "TLS 1.3", tone: "green" },
          {
            from: server,
            to: client,
            label: { zh: "透传 ServerHello", en: "ServerHello relayed" },
            sub: { zh: "拼接原 TCP · 零重拨", en: "splice existing TCP · no redial" },
            tone: "green",
          },
        ],
      },
      {
        title: { zh: "路径 B", en: "Path B" },
        sub: "TLS 1.2 / HRR",
        tone: "amber",
        banded: true,
        msgs: [
          { from: origin, to: server, label: "ServerHello / HRR", sub: "TLS 1.2", tone: "amber" },
          {
            from: server,
            to: client,
            label: "ServerHello + UpgradeTag",
            sub: { zh: "原地升级 REALITY TLS 1.3", en: "in-place REALITY TLS 1.3 upgrade" },
            tone: "amber",
          },
        ],
      },
      {
        title: { zh: "路径 C", en: "Path C" },
        sub: { zh: "明文 / 探测", en: "plain / probe" },
        tone: "violet",
        banded: true,
        msgs: [
          {
            from: client,
            to: server,
            label: { zh: "合法：REALITY + Vision", en: "valid: REALITY + Vision" },
            sub: { zh: "新建连接 · Chrome 155 指纹", en: "new dial · Chrome 155 fingerprint" },
            tone: "violet",
          },
          {
            from: server,
            to: origin,
            label: { zh: "探测：原样转发首包", en: "probe: replay first bytes" },
            sub: { zh: "→ target / fallbacks", en: "→ target / fallbacks" },
            tone: "red",
            dash: true,
          },
        ],
      },
    ];

    const top = laneHeaders(c, lanes, 0, cw);
    const STEP = 50;
    const GAP = 10;

    // pass 1: layout
    let y = top + 18;
    const placed = groups.map((g) => {
      const y0 = y;
      const ys = g.msgs.map((_, i) => y0 + 30 + i * STEP);
      const h = g.msgs.length * STEP + 6;
      y += h + GAP;
      return { g, y0, h, ys };
    });
    const bottom = y - GAP;

    // pass 2: bands, lifelines, messages
    for (const p of placed) if (p.g.banded) band(c, p.y0, p.h, p.g.tone);
    lifelines(c, lanes, top, bottom);
    for (const p of placed) {
      phase(c, p.y0 + 6, p.y0 + p.h - 6, p.g.title, p.g.sub, p.g.tone);
      p.g.msgs.forEach((m, i) =>
        msg(c, m.from.x, m.to.x, p.ys[i], m.label, { sub: m.sub, tone: m.tone, dash: m.dash }),
      );
    }

    // footnotes
    let fy = bottom + 26;
    const notes: L[] = [
      {
        zh: "Linux 裸 TCP：下行立即 splice(2)，上行在 Healthy 后切换。",
        en: "Linux bare TCP: downstream splice(2) at once, upstream after Healthy.",
      },
      {
        zh: "mldsa65-*、ver-limit、client-ver 仅作用于普通 REALITY 握手（路径 C 与 PQ 模式）。",
        en: "mldsa65-*, ver-limit and client-ver apply only to plain REALITY (Path C, PQ mode).",
      },
    ];
    for (const n of notes) {
      c.text(GUTTER - 14, fy, n, { size: 12, fill: c.p.muted, maxWidth: c.width - GUTTER + 14 });
      fy += 18;
    }
    return fy - 10;
  },
};

export default dirtlsHandshake;
