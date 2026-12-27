import type { DocMeta } from "./docs";

/** Splits pages by section, in the order of the pages. Pages without a section share one with the label "". */
export function groupBySection<T extends Pick<DocMeta, "section">>(docs: readonly T[]): { label: string; docs: T[] }[] {
  const sections = new Map<string, T[]>();
  for (const doc of docs) {
    const pages = sections.get(doc.section);
    if (pages) pages.push(doc);
    else sections.set(doc.section, [doc]);
  }
  return [...sections].map(([label, pages]) => ({ label, docs: pages }));
}
