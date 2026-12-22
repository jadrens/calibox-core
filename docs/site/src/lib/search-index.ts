import { parseHeadings, type Heading } from "@components/reading/headings";
import { getAllDocs, getDocBySlug } from "./docs";
import type { Locale } from "./i18n";
import type { SearchEntry } from "./search";

/** One entry per page, heading and config field. Written to /search/<locale>.json at build time. */
export function buildSearchIndex(locale: Locale): SearchEntry[] {
  return getAllDocs(locale).flatMap((meta) => {
    const content = getDocBySlug(meta.slugParts, locale)?.content ?? "";
    const lines = content.split(/\r?\n/);
    // `start` is the first line of the body and `line` the first line of the entry, both counted from 0.
    const found: { entry: SearchEntry; line: number; start: number }[] = [
      { entry: { slug: meta.slug, id: "", text: meta.title, parents: [], body: "" }, line: 0, start: 0 },
    ];

    const visit = (items: Heading[], parents: string[]) => {
      for (const h of items) {
        const line = h.line - 1;
        if (h.level === 1) {
          found[0].start = line + 1;
          visit(h.children, parents);
          continue;
        }
        found.push({
          entry: { slug: meta.slug, id: h.id, text: h.text, parents, body: "", field: h.isField },
          line,
          // The signature of a field is part of its body.
          start: h.isField ? line : line + 1,
        });
        visit(h.children, [...parents, h.text]);
      }
    };
    visit(parseHeadings(content).headings, [meta.title]);

    return found.map(({ entry, start }, i) => {
      const body = lines.slice(start, found[i + 1]?.line).join("\n").trim();
      const intro = !entry.id && !body.startsWith(meta.description) ? `${meta.description}\n\n` : "";
      return { ...entry, body: (intro + body).trim() };
    });
  });
}
