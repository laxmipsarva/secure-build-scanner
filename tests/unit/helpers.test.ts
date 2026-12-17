import { describe, expect, it } from "vitest";
import { locateOffset } from "../../src/core/helpers.js";
import { scan } from "../../src/core/scanner.js";
import type { Rule, SourceFile } from "../../src/core/types.js";
import sqlInjection from "../../src/rules/sql-injection.js";

/** The original linear-scan implementation, kept as the reference for expected output. */
function naiveLocate(content: string, offset: number) {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < offset; i++) {
    if (content[i] === "\n") {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: offset - lastNewline };
}

function sourceFile(content: string): SourceFile {
  return { path: "/x/big.js", relativePath: "big.js", content, lines: content.split(/\r?\n/) };
}

describe("locateOffset", () => {
  it("matches a linear scan at every offset, including on newlines and CRLF", () => {
    const samples = ["", "a", "\n", "\n\n", "ab\ncd\r\nef\n", "x\n\ny\nlast line no newline"];
    for (const content of samples) {
      for (let offset = 0; offset <= content.length; offset++) {
        expect(locateOffset(content, offset)).toEqual(naiveLocate(content, offset));
      }
    }
  });

  it("stays correct when alternating between files", () => {
    const a = "one\ntwo\nthree";
    const b = "\n\n\n\nfive";
    expect(locateOffset(a, 8)).toEqual({ line: 3, column: 1 });
    expect(locateOffset(b, 4)).toEqual({ line: 5, column: 1 });
    expect(locateOffset(a, 4)).toEqual({ line: 2, column: 1 });
  });

  it("locates many findings in a large file in linear time", () => {
    // 20k lines, one finding each: the old per-finding scan took minutes on this input.
    const content = Array.from(
      { length: 20_000 },
      (_, i) => `db.query("SELECT * FROM users WHERE id = " + req.params.id${i});`,
    ).join("\n");
    const start = Date.now();
    const findings = sqlInjection.check(sourceFile(content));
    expect(findings.length).toBeGreaterThanOrEqual(20_000);
    expect(findings.at(-1)!.line).toBe(20_000);
    expect(Date.now() - start).toBeLessThan(5_000);
  });
});

describe("scan", () => {
  it("keeps every finding when a rule returns more than the call stack can spread", async () => {
    const many: Rule = {
      id: "many",
      category: "Many",
      description: "returns 200k findings",
      check: (file) =>
        Array.from({ length: 200_000 }, (_, i) => ({
          ruleId: "many",
          category: "Many",
          severity: "info" as const,
          message: "m",
          file: file.relativePath,
          line: i + 1,
          snippet: "",
          recommendation: "r",
        })),
    };
    const result = await scan({ root: new URL("../fixtures/sql-injection.vuln.js", import.meta.url).pathname }, [many]);
    expect(result.findings).toHaveLength(200_000);
  });
});
