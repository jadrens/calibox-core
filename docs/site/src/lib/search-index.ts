import { parseHeadings, type Heading } from "@components/reading/headings";
import { getAllDocs, getDocBySlug } from "./docs";
import type { Locale } from "./i18n";
import type { SearchEntry } from "./search";

/** First line of prose below a heading or field signature, without Markdown syntax. */
function snippetAfter(lines: string[], line: number): string {
  for (let i = line; i < lines.length; i++) {
    const text = lines[i].trim();
    if (!text) continue;
    if (/^(?:#|```|\||>|!\[|\*\*`)/.test(text)) return "";
    return text
      .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
      .replace(/[`*\\]/g, "")
      .slice(0, 160);
  }
  return "";
}

/** One entry per page, heading and config field. Written to /search/<locale>.json at build time. */
export function buildSearchIndex(locale: Locale): SearchEntry[] {
  return getAllDocs(locale).flatMap((meta) => {
    const content = getDocBySlug(meta.slugParts, locale)?.content ?? "";
    const { headings, idsByLine } = parseHeadings(content);
    const lines = content.split(/\r?\n/);
    const lineById = new Map([...idsByLine].map(([line, id]) => [id, line]));
    const page = { slug: meta.slug, page: meta.title };
    const entries: SearchEntry[] = [
      { ...page, id: "", text: meta.title, path: meta.categoryLabel, snippet: meta.description },
    ];

    const visit = (items: Heading[], parents: string[]) => {
      for (const h of items) {
        if (h.level > 1) {
          entries.push({
            ...page,
            id: h.id,
            text: h.text,
            path: [meta.title, ...parents].join(" › "),
            snippet: snippetAfter(lines, lineById.get(h.id) ?? lines.length),
            field: h.isField,
          });
        }
        visit(h.children, h.level > 1 ? [...parents, h.text] : parents);
      }
    };
    visit(headings, []);
    return entries;
  });
}
