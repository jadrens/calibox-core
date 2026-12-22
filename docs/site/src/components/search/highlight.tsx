import type { ReactNode } from "react";

/** Splits text into alternating plain and matched parts. Odd positions are matches. */
export function splitMatches(text: string, pattern: RegExp): string[] {
  const parts: string[] = [];
  let end = 0;
  for (const match of text.matchAll(pattern)) {
    parts.push(text.slice(end, match.index), match[0]);
    end = match.index + match[0].length;
  }
  parts.push(text.slice(end));
  return parts;
}

export function markText(text: string, pattern: RegExp | null): ReactNode {
  if (!pattern) return text;
  return splitMatches(text, pattern).map((part, i) => (i % 2 ? <mark key={i}>{part}</mark> : part));
}
