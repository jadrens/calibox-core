import type { HistoryPoint, HistoryResponse, HistoryStep } from '~/api/statsHistory';

// 日期和小时都按内核所在机器的时区划分，浏览器可能在另一个时区，
// 所以只读取时间字符串本身，不转换成浏览器的本地时间
const DAY_MS = 86_400_000;
export const STEP_MS: Record<HistoryStep, number> = {
  '5m': 300_000,
  '1h': 3_600_000,
  '1d': DAY_MS,
};

export const dateOf = (iso: string) => iso.slice(0, 10);
export const hourOf = (iso: string) => Number(iso.slice(11, 13));

export function offsetMs(iso: string): number {
  const m = /([+-])(\d\d):(\d\d)$/.exec(iso);
  if (!m) return 0;
  return (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) * 60_000;
}

/** YYYY-MM-DDTHH:MM，按内核时区 */
export function coreTime(ms: number, offset: number): string {
  return new Date(ms + offset).toISOString().slice(0, 16);
}

export function addDays(date: string, days: number): string {
  return new Date(Date.parse(`${date}T00:00:00Z`) + days * DAY_MS).toISOString().slice(0, 10);
}

export function daysBetween(from: string, to: string): number {
  return Math.round((Date.parse(to) - Date.parse(from)) / DAY_MS);
}

export function addMonths(month: string, count: number): string {
  const [y, m] = month.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1 + count, 1)).toISOString().slice(0, 7);
}

export const lastDayOf = (month: string) => addDays(`${addMonths(month, 1)}-01`, -1);

/** 日历从周一开始，返回整周的日期 */
export function calendarDays(month: string): string[] {
  const first = `${month}-01`;
  const lead = (new Date(`${first}T00:00:00Z`).getUTCDay() + 6) % 7;
  const start = addDays(first, -lead);
  const total = Math.ceil((lead + Number(lastDayOf(month).slice(8))) / 7) * 7;
  return Array.from({ length: total }, (_, i) => addDays(start, i));
}

export const totalOf = (p?: { upload: number; download: number }) =>
  p ? p.upload + p.download : 0;

const EMPTY = { upload: 0, download: 0, connections: 0 };

/** 内核省略没有流量的时段，画线时要补成 0，否则会把空白连成斜线 */
export function fillPoints(data: HistoryResponse, now: number): HistoryPoint[] {
  const out: HistoryPoint[] = [];
  if (data.step === '1d') {
    const known = new Map(data.points.map((p) => [dateOf(p.start), p]));
    const today = dateOf(coreTime(now, offsetMs(data.startedAt)));
    const first = data.first ? dateOf(data.first) : today;
    const from = dateOf(data.from) > first ? dateOf(data.from) : first;
    const last = dateOf(coreTime(Date.parse(data.to) - 1, offsetMs(data.to)));
    const end = last < today ? last : today;
    for (let day = from; day <= end; day = addDays(day, 1)) {
      out.push(known.get(day) ?? { ...EMPTY, start: `${day}T00:00:00` });
    }
    return out;
  }
  const known = new Map(data.points.map((p) => [Date.parse(p.start), p]));
  const from = Math.max(Date.parse(data.from), data.first ? Date.parse(data.first) : now);
  const end = Math.min(Date.parse(data.to), now);
  const offset = offsetMs(data.from);
  for (let ms = from; ms < end; ms += STEP_MS[data.step]) {
    out.push(known.get(ms) ?? { ...EMPTY, start: coreTime(ms, offset) });
  }
  return out;
}

/** 流量分布很偏，开方后小流量的格子也能看出差别。0 表示没有流量 */
export function heatLevel(value: number, max: number): number {
  if (value <= 0 || max <= 0) return 0;
  return Math.max(1, Math.ceil(Math.sqrt(value / max) * 5));
}

export function niceMax(max: number): number {
  if (max <= 0) return 1000;
  const base = 10 ** Math.floor(Math.log10(max));
  return ([1, 2, 2.5, 5, 10].find((n) => n * base >= max) ?? 10) * base;
}
