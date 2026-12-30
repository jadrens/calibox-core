export interface DiffLine {
  kind: 'context' | 'add' | 'remove';
  oldLineNo: number | null;
  newLineNo: number | null;
  text: string;
}

export interface DiffHunk {
  header: string;
  lines: DiffLine[];
}

function splitLines(text: string): string[] {
  const normalized = text.replace(/\r\n/g, '\n');
  if (normalized.length === 0) return [];
  const lines = normalized.split('\n');
  if (lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

/**
 * Computes compact unified diff hunks (with 3 lines of context) between two YAML strings.
 */
export function computeUnifiedDiff(before: string, after: string, contextLines = 3): DiffHunk[] {
  if (before === after) return [];
  const a = splitLines(before);
  const b = splitLines(after);

  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const midA = a.slice(prefix, a.length - suffix);
  const midB = b.slice(prefix, b.length - suffix);

  const raw: DiffLine[] = [];
  for (let i = 0; i < prefix; i += 1) {
    raw.push({ kind: 'context', oldLineNo: i + 1, newLineNo: i + 1, text: a[i] });
  }

  // LCS DP over the differing middle window (fallback to block replace if huge).
  if (midA.length * midB.length <= 400_000) {
    const rows = midA.length + 1;
    const cols = midB.length + 1;
    const dp = new Int32Array(rows * cols);
    for (let i = midA.length - 1; i >= 0; i -= 1) {
      for (let j = midB.length - 1; j >= 0; j -= 1) {
        dp[i * cols + j] =
          midA[i] === midB[j]
            ? dp[(i + 1) * cols + (j + 1)] + 1
            : Math.max(dp[(i + 1) * cols + j], dp[i * cols + (j + 1)]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < midA.length && j < midB.length) {
      if (midA[i] === midB[j]) {
        raw.push({
          kind: 'context',
          oldLineNo: prefix + i + 1,
          newLineNo: prefix + j + 1,
          text: midA[i],
        });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
        raw.push({
          kind: 'remove',
          oldLineNo: prefix + i + 1,
          newLineNo: null,
          text: midA[i],
        });
        i += 1;
      } else {
        raw.push({
          kind: 'add',
          oldLineNo: null,
          newLineNo: prefix + j + 1,
          text: midB[j],
        });
        j += 1;
      }
    }
    while (i < midA.length) {
      raw.push({
        kind: 'remove',
        oldLineNo: prefix + i + 1,
        newLineNo: null,
        text: midA[i],
      });
      i += 1;
    }
    while (j < midB.length) {
      raw.push({
        kind: 'add',
        oldLineNo: null,
        newLineNo: prefix + j + 1,
        text: midB[j],
      });
      j += 1;
    }
  } else {
    for (let i = 0; i < midA.length; i += 1) {
      raw.push({ kind: 'remove', oldLineNo: prefix + i + 1, newLineNo: null, text: midA[i] });
    }
    for (let j = 0; j < midB.length; j += 1) {
      raw.push({ kind: 'add', oldLineNo: null, newLineNo: prefix + j + 1, text: midB[j] });
    }
  }

  for (let i = 0; i < suffix; i += 1) {
    const ai = a.length - suffix + i;
    const bi = b.length - suffix + i;
    raw.push({ kind: 'context', oldLineNo: ai + 1, newLineNo: bi + 1, text: a[ai] });
  }

  const changedIdx: number[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i].kind !== 'context') changedIdx.push(i);
  }
  if (changedIdx.length === 0) return [];

  const ranges: Array<[number, number]> = [];
  for (const idx of changedIdx) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(raw.length - 1, idx + contextLines);
    const last = ranges[ranges.length - 1];
    if (last && start <= last[1] + 1) {
      last[1] = Math.max(last[1], end);
    } else {
      ranges.push([start, end]);
    }
  }

  return ranges.map(([start, end]) => {
    const lines = raw.slice(start, end + 1);
    const firstOld = lines.find((l) => l.oldLineNo !== null)?.oldLineNo ?? 1;
    const firstNew = lines.find((l) => l.newLineNo !== null)?.newLineNo ?? 1;
    const oldCount = lines.filter((l) => l.kind !== 'add').length;
    const newCount = lines.filter((l) => l.kind !== 'remove').length;
    return {
      header: `@@ -${firstOld},${oldCount} +${firstNew},${newCount} @@`,
      lines,
    };
  });
}
