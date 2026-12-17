import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scan } from "../../src/core/scanner.js";
import { formatGitlabSast } from "../../src/core/report.js";
import { allRules } from "../../src/rules/index.js";

const fixtures = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures");

describe("gitlab sast report", () => {
  it("emits a schema 15.x SAST report with one vulnerability per finding", async () => {
    const result = await scan({ root: fixtures }, allRules);
    const report = JSON.parse(formatGitlabSast(result, allRules, { endTime: Date.UTC(2026, 0, 2, 3, 4, 5) }));

    expect(report.version).toMatch(/^15\./);
    expect(report.scan.type).toBe("sast");
    expect(report.scan.status).toBe("success");
    expect(report.scan.end_time).toBe("2026-01-02T03:04:05");
    expect(report.scan.start_time).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
    for (const tool of [report.scan.analyzer, report.scan.scanner]) {
      expect(tool).toMatchObject({ id: "build-scanner", name: "build-scanner", vendor: { name: "build-scanner" } });
    }
    expect(report.vulnerabilities).toHaveLength(result.findings.length);
    const ids = new Set(report.vulnerabilities.map((v: { id: string }) => v.id));
    expect(ids.size).toBe(result.findings.length);
  });

  it("maps severity, identifiers, and a project-relative location for a finding", async () => {
    const result = await scan({ root: join(fixtures, "sql-injection.vuln.js") }, allRules);
    const report = JSON.parse(formatGitlabSast(result, allRules, { sourceRoot: fixtures, baseDir: join(fixtures, "..") }));
    const vuln = report.vulnerabilities[0];
    const finding = result.findings[0]!;

    expect(vuln.severity).toBe("High");
    expect(vuln.name).toBe("SQL Injection");
    expect(vuln.description).toBe(finding.message);
    expect(vuln.solution).toBe(finding.recommendation);
    expect(vuln.identifiers).toEqual([
      { type: "build_scanner_rule_id", name: "SQL Injection (sql-injection)", value: "sql-injection" },
    ]);
    expect(vuln.location).toEqual({ file: "fixtures/sql-injection.vuln.js", start_line: finding.line, end_line: finding.line });
  });

  it("gives the same finding the same id on every run", async () => {
    const result = await scan({ root: join(fixtures, "sql-injection.vuln.js") }, allRules);
    const first = JSON.parse(formatGitlabSast(result, allRules));
    const second = JSON.parse(formatGitlabSast(result, allRules, { endTime: Date.now() + 60_000 }));
    expect(second.vulnerabilities.map((v: { id: string }) => v.id)).toEqual(
      first.vulnerabilities.map((v: { id: string }) => v.id),
    );
    expect(first.vulnerabilities[0].id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  });
});
