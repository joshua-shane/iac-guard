import path from "node:path";
import type { Finding, ScanResult, Severity } from "./types.js";
import { allRuleMeta } from "./registry.js";
import { SEVERITY_ORDER } from "./types.js";
import { VERSION } from "./util.js";

export function formatJson(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: "iac-guard",
      version: VERSION,
      root: result.root,
      summary: summarize(result.findings),
      findings: result.findings,
      skipped: result.skipped,
      filesScanned: result.filesScanned,
    },
    null,
    2
  );
}

function summarize(findings: Finding[]): Record<string, number> {
  const out: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) out[f.severity]++;
  return out;
}

const ANSI: Record<string, string> = {
  reset: "\x1b[0m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  redBold: "\x1b[1m\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  bold: "\x1b[1m",
};

const SEV_COLOR: Record<Severity, keyof typeof ANSI> = {
  critical: "redBold",
  high: "red",
  medium: "yellow",
  low: "cyan",
  info: "gray",
};

/** Human table grouped by file, then by resource for readable output. */
export function formatTable(result: ScanResult, color: boolean, quiet: boolean): string {
  const c = (s: string, col: keyof typeof ANSI) => (color ? ANSI[col] + s + ANSI.reset : s);
  const lines: string[] = [];
  if (result.findings.length === 0) {
    lines.push(c("No findings at or above the reporting threshold.", "bold"));
  } else {
    const byFile = new Map<string, Finding[]>();
    for (const f of result.findings) {
      if (!byFile.has(f.file)) byFile.set(f.file, []);
      byFile.get(f.file)!.push(f);
    }
    for (const [file, fs] of byFile) {
      lines.push("");
      lines.push(c(file, "bold"));
      // group by resource so like findings stay together
      const byRes = new Map<string, Finding[]>();
      for (const f of fs) {
        const key = f.resource ?? "(file)";
        if (!byRes.has(key)) byRes.set(key, []);
        byRes.get(key)!.push(f);
      }
      for (const [res, items] of byRes) {
        lines.push(c(`  ${res}`, "dim"));
        for (const f of items) {
          const sev = f.severity.toUpperCase().padEnd(8);
          const loc = f.column ? `${f.line}:${f.column}` : `${f.line}`;
          lines.push(`    ${c(sev, SEV_COLOR[f.severity])} ${c(f.ruleId.padEnd(8), "bold")} ${c(loc.padEnd(7), "dim")} ${f.title}`);
          if (f.snippet) lines.push(`      ${c(`│ ${truncate(f.snippet, 110)}`, "gray")}`);
        }
      }
    }
    lines.push("");
    const s = summarize(result.findings);
    lines.push(
      `${result.findings.length} finding(s): ` +
        ["critical", "high", "medium", "low", "info"]
          .filter((k) => s[k] > 0)
          .map((k) => c(`${s[k]} ${k}`, SEV_COLOR[k as Severity]))
          .join(", ")
    );
  }
  if (!quiet && result.skipped.length > 0) {
    lines.push(c(`Skipped/notable: ${result.skipped.length}`, "dim"));
    for (const sk of result.skipped.slice(0, 10)) lines.push(c(`  ${sk.file}: ${sk.note}`, "dim"));
    if (result.skipped.length > 10) lines.push(c(`  …and ${result.skipped.length - 10} more`, "dim"));
  }
  return lines.join("\n");
}

function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

/** SARIF 2.1.0 log. Rule metadata drives driver.rules. */
export function formatSarif(result: ScanResult, root: string): string {
  const rules = allRuleMeta();
  const ruleIndex = new Map(rules.map((r, i) => [r.id, i]));
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "iac-guard",
            version: VERSION,
            informationUri: "https://github.com/joshua-shane/iac-guard",
            rules: rules.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.description}\n\n${r.remediation}` },
              helpUri: r.referenceUrl,
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: { "security-severity": String(securitySeverity(r.severity)), confidence: r.confidence, kinds: r.kinds },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ruleIndex.get(f.ruleId),
          level: sarifLevel(f.severity),
          message: { text: `${f.title} — ${f.description}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file, uriBaseId: "%SRCROOT%", index: 0 },
                region: { startLine: f.line, startColumn: f.column ?? 1, snippet: { text: f.snippet } },
              },
            },
          ],
          properties: { resource: f.resource, confidence: f.confidence },
        })),
        columnKind: "utf16CodeUnits",
        originalUriBaseIds: { "%SRCROOT%": { uri: `file:///${path.resolve(root).replace(/\\/g, "/").replace(/^([A-Za-z]:)/, "/$1")}` } },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function securitySeverity(sev: Severity): number {
  const map: Record<Severity, number> = { info: 1, low: 4, medium: 6, high: 8, critical: 9.5 };
  return map[sev];
}
