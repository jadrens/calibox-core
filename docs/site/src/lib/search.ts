export interface SearchEntry {
  slug: string;
  page: string;
  /** Heading id on the page. Empty for the page itself. */
  id: string;
  text: string;
  path: string;
  snippet: string;
  field?: boolean;
}

function score(entry: SearchEntry, terms: string[]): number {
  const text = entry.text.toLowerCase();
  const path = `${entry.path} ${entry.slug}`.toLowerCase();
  const snippet = entry.snippet.toLowerCase();
  let total = entry.id ? 0 : 5;
  for (const term of terms) {
    if (text === term) total += 100;
    else if (text.startsWith(term)) total += 60;
    else if (text.includes(term)) total += 40;
    else if (path.includes(term)) total += 15;
    else if (snippet.includes(term)) total += 8;
    else return 0;
  }
  return total;
}

export function searchEntries(entries: SearchEntry[], query: string, limit = 30): SearchEntry[] {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return entries.filter((e) => !e.id);
  return entries
    .map((entry) => ({ entry, value: score(entry, terms) }))
    .filter((r) => r.value > 0)
    .sort((a, b) => b.value - a.value)
    .slice(0, limit)
    .map((r) => r.entry);
}
