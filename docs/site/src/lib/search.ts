import MiniSearch from "minisearch";

export interface SearchEntry {
  slug: string;
  /** Heading id on the page. Empty for the page itself. */
  id: string;
  text: string;
  /** Page title and the headings above this entry. */
  parents: string[];
  /** Markdown source from this entry up to the next one. */
  body: string;
  field?: boolean;
}

export interface SearchResult {
  entry: SearchEntry;
  /** Markdown shown below the title. */
  excerpt: string;
  /** Matches every word to highlight. Null when there is no query. */
  highlight: RegExp | null;
}

const WORD = /\p{Script=Han}+|(?:(?!\p{Script=Han})[\p{L}\p{N}_])+/gu;
const HAN = /^\p{Script=Han}/u;
/** Field entries appended to a section that has little text of its own. */
const MAX_EXCERPT_FIELDS = 6;

const words = (text: string) => text.toLowerCase().match(WORD) ?? [];

function bigrams(run: string): string[] {
  const chars = [...run];
  return chars.slice(1).map((c, i) => chars[i] + c);
}

/**
 * Chinese has no spaces, so it is indexed by pairs of characters. A single character is found as the
 * prefix of a pair, which leaves out the last one of each run.
 */
const indexTokens = (text: string) =>
  words(text).flatMap((w) => (HAN.test(w) ? [...bigrams(w), [...w].at(-1)!] : [w]));
const queryTokens = (text: string) =>
  words(text).flatMap((w) => (HAN.test(w) && [...w].length > 1 ? bigrams(w) : [w]));

function highlightPattern(terms: Iterable<string>): RegExp | null {
  // The longest term first, so that a whole phrase wins over its parts. Terms contain only letters and digits.
  const sorted = [...new Set(terms)].sort((a, b) => b.length - a.length);
  if (sorted.length === 0) return null;
  const parts = sorted.map((t) => (HAN.test(t) ? t : `(?<![A-Za-z0-9_])${t}(?![A-Za-z0-9_])`));
  return new RegExp(parts.join("|"), "giu");
}

/** Indexes in small steps, so that the page stays responsive. */
export async function createSearch(entries: SearchEntry[]) {
  const index = new MiniSearch<{ id: number; text: string; parents: string; body: string }>({
    fields: ["text", "parents", "body"],
    tokenize: indexTokens,
    searchOptions: {
      tokenize: queryTokens,
      boost: { text: 4, parents: 1.5 },
      prefix: (term) => !HAN.test(term) || [...term].length === 1,
      combineWith: "AND",
    },
  });
  await index.addAllAsync(
    entries.map((e, id) => ({ id, text: e.text, parents: `${e.parents.join(" ")} ${e.slug}`, body: e.body })),
    { chunkSize: 20 },
  );

  const excerptOf = (at: number): string => {
    const entry = entries[at];
    const parts = [entry.body];
    if (!entry.field && entry.id) {
      for (let i = at + 1; i <= at + MAX_EXCERPT_FIELDS && entries[i]?.field; i++) parts.push(entries[i].body);
    }
    return parts.filter(Boolean).join("\n\n");
  };

  return function search(query: string, limit = 20): SearchResult[] {
    if (!query.trim()) {
      return entries
        .filter((e) => !e.id)
        .map((entry) => ({ entry, excerpt: entry.body.split(/\n\s*\n/)[0], highlight: null }));
    }
    const phrase = words(query).join(" ");
    const boostDocument = (id: number) => (words(entries[id].text).join(" ") === phrase ? 3 : 1);
    const fuzzy = (term: string) => (term.length > 3 && !HAN.test(term) ? 0.25 : false);

    // Typos are only considered when nothing matches as typed.
    let hits = index.search(query, { boostDocument });
    if (hits.length === 0) hits = index.search(query, { boostDocument, fuzzy });
    if (hits.length === 0) hits = index.search(query, { boostDocument, fuzzy, combineWith: "OR" });

    // Chinese terms come from the query: an index term may reach one character past the match.
    const han = [...words(query), ...queryTokens(query)].filter((w) => HAN.test(w));
    return hits.slice(0, limit).map((hit) => ({
      entry: entries[hit.id],
      excerpt: excerptOf(hit.id),
      highlight: highlightPattern([...han, ...hit.terms.filter((t) => !HAN.test(t))]),
    }));
  };
}

export type Search = Awaited<ReturnType<typeof createSearch>>;
