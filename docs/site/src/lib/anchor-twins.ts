import { parseHeadings, type Heading } from "@components/reading/headings";
import { getDocBySlug } from "./docs";
import type { Locale } from "./i18n";

/**
 * Heading ids of a page mapped to the ids of the same sections in the other language. Ids that are equal
 * in both are left out. Sections missing from the other language map to the section above them.
 */
export function getAnchorTwins(slugParts: string[], locale: Locale): Record<string, string> {
  const doc = getDocBySlug(slugParts, locale);
  const other = getDocBySlug(slugParts, locale === "en" ? "zh" : "en");
  if (!doc || !other) return {};
  const twins: Record<string, string> = {};

  const pair = (own: Heading[], theirs: Heading[], parent: string | null) => {
    // Headings are translated one by one, so equal counts mean equal order.
    const aligned = own.length === theirs.length;
    let above = parent;
    own.forEach((h, i) => {
      const twin = aligned ? theirs[i] : theirs.find((t) => t.id === h.id);
      if (twin) above = twin.id;
      if (above !== null && above !== h.id) twins[h.id] = above;
      pair(h.children, twin?.children ?? [], above);
    });
  };
  pair(parseHeadings(doc.content).headings, parseHeadings(other.content).headings, null);
  return twins;
}
