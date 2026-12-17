import type { Finding, Rule, Severity, SourceFile } from "./types.js";

// Offsets of each line's first character, for the most recently located content. Rules locate
// many findings in the same file back to back, so one cached entry turns each lookup from a
// scan of the file up to the offset into a binary search.
let cachedContent: string | undefined;
let cachedLineStarts: number[] = [0];

function lineStartsOf(content: string): number[] {
  if (content !== cachedContent) {
    const starts = [0];
    for (let i = content.indexOf("\n"); i !== -1; i = content.indexOf("\n", i + 1)) starts.push(i + 1);
    cachedContent = content;
    cachedLineStarts = starts;
  }
  return cachedLineStarts;
}

/** Locates the 1-based line/column for a character offset within file content. */
export function locateOffset(content: string, offset: number): { line: number; column: number } {
  const starts = lineStartsOf(content);
  // Find the last line start <= offset.
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= offset) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: offset - starts[lo]! + 1 };
}

export function makeFinding(
  rule: Pick<Rule, "id" | "category">,
  file: SourceFile,
  severity: Severity,
  message: string,
  offset: number,
  recommendation: string,
): Finding {
  const { line, column } = locateOffset(file.content, offset);
  const snippet = (file.lines[line - 1] ?? "").trim().slice(0, 200);
  return {
    ruleId: rule.id,
    category: rule.category,
    severity,
    message,
    file: file.relativePath,
    line,
    column,
    snippet,
    recommendation,
  };
}

/** Runs a regex with the global flag over content and yields each match. */
export function* matchAll(content: string, pattern: RegExp): Generator<RegExpExecArray> {
  const re = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g");
  let match: RegExpExecArray | null;
  while ((match = re.exec(content)) !== null) {
    yield match;
    if (match[0].length === 0) re.lastIndex++;
  }
}
