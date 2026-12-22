/** Only an explicit, nonempty trailing {tag} marks a relay variant. */
export function parseRelayName(name: string): { base: string; tag: string } | undefined {
  if (!name.endsWith('}')) return undefined;
  const match = /^([^{}\r\n]+)\{([^{}\r\n]+)\}$/.exec(name);
  if (!match || !match[1].trim() || !match[2].trim()) return undefined;
  return { base: match[1], tag: match[2] };
}

export type RelayGroupedEntry = { name: string; variants: string[]; hasBase: boolean };

/** Fold any explicit trailing {tag} under its base even when the base proxy is absent. */
export function groupRelayVariants(names: string[]): RelayGroupedEntry[] {
  const present = new Set(names);
  const entries = new Map<string, RelayGroupedEntry>();
  for (const name of names) {
    const relay = parseRelayName(name);
    if (relay) {
      let entry = entries.get(relay.base);
      if (!entry) {
        entry = { name: relay.base, variants: [], hasBase: present.has(relay.base) };
        entries.set(relay.base, entry);
      }
      entry.variants.push(name);
    } else if (!entries.has(name)) {
      entries.set(name, { name, variants: [], hasBase: true });
    }
  }
  return Array.from(entries.values());
}
