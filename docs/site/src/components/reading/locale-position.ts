import { findActiveHeading } from "./active-heading";

/** The article on screen. */
interface Article {
  /** Listed headings and fields, in page order. */
  headings: HTMLElement[];
  twins: Record<string, string>;
}

interface Position {
  path: string;
  id: string;
  /** Distance from the top of the window to the heading. */
  top: number;
  /** How much of the section is above the trigger line, from 0 to 1. */
  passed: number;
  savedAt: number;
}

/** A heading above this line is the active one: navbar height plus a gap. */
export const ACTIVE_LINE = 96;
const NAVBAR_BOTTOM = 64;
/** Fonts and images may still move the text for a moment after the page appears. */
const SETTLE_MS = 1000;
const EXPIRES_MS = 15_000;

let article: Article | null = null;
let saved: Position | null = null;

export function registerArticle(next: Article): () => void {
  article = next;
  return () => {
    if (article === next) article = null;
  };
}

function sectionEnd(headings: HTMLElement[], index: number): number {
  const next = headings[index + 1];
  return next
    ? next.getBoundingClientRect().top
    : document.documentElement.getBoundingClientRect().bottom;
}

/**
 * Remembers the section being read before switching to `path`, the same page in the other language.
 * Returns the id of that section there, or null at the top of the page or outside an article.
 */
export function saveReadingPosition(path: string): string | null {
  saved = null;
  if (!article) return null;
  const { headings, twins } = article;
  const activeId = findActiveHeading(headings, ACTIVE_LINE);
  const index = headings.findIndex((el) => el.id === activeId);
  if (index < 0) return null;
  const top = headings[index].getBoundingClientRect().top;
  const length = Math.max(sectionEnd(headings, index) - top, 1);
  const id = twins[headings[index].id] ?? headings[index].id;
  saved = { path, id, top, passed: Math.min((ACTIVE_LINE - top) / length, 1), savedAt: performance.now() };
  // The first heading is the page title, which gets no hash.
  return index === 0 ? null : id;
}

export function hasReadingPosition(path: string): boolean {
  return saved?.path === path && performance.now() - saved.savedAt < EXPIRES_MS;
}

/** Scrolls to the remembered position. Returns a cleanup function, or null if there is none for this page. */
export function restoreReadingPosition(
  path: string,
  container: HTMLElement,
  headings: HTMLElement[],
): (() => void) | null {
  const position = saved;
  if (!position || !hasReadingPosition(path)) return null;
  const index = headings.findIndex((el) => el.id === position.id);
  if (index < 0) return null;

  const apply = () => {
    const top = headings[index].getBoundingClientRect().top;
    // Keep a visible heading where it was. Further down, translations differ in length, so go by share.
    const wanted =
      position.top >= NAVBAR_BOTTOM
        ? position.top
        : ACTIVE_LINE - position.passed * (sectionEnd(headings, index) - top);
    window.scrollBy({ top: top - Math.min(wanted, ACTIVE_LINE - 1), behavior: "instant" });
  };

  const observer = new ResizeObserver(apply);
  const inputs = ["wheel", "touchstart", "pointerdown", "keydown"] as const;
  const stop = () => {
    observer.disconnect();
    clearTimeout(timer);
    inputs.forEach((type) => window.removeEventListener(type, finish));
  };
  const finish = () => {
    stop();
    if (saved === position) saved = null;
  };
  const timer = setTimeout(finish, SETTLE_MS);
  inputs.forEach((type) => window.addEventListener(type, finish, { passive: true }));
  apply();
  observer.observe(container);
  return stop;
}
