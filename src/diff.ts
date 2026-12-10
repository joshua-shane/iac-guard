import fs from "node:fs";
import type { Finding, Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";

export interface ScanJson {
  findings: Finding[];
  tool?: string;
  version?: string;
}

export interface DiffResult {
  added: Finding[];
  removed: Finding[];
  unchanged: number;
}

/** Key excludes line/column so refactors that shift lines still match. */
function key(f: Finding): string {
  return `${f.ruleId}|${f.file}|${f.resource ?? ""}|${f.snippet.replace(/\s+/g, " ").slice(0, 80)}`;
}

export function loadScan(file: string): ScanJson {
  const raw = fs.readFileSync(file, "utf8");
  const data = JSON.parse(raw) as ScanJson;
  if (!Array.isArray(data.findings)) throw new Error(`${file} does not look like iac-guard --json output (missing findings[])`);
  return data;
}

export function diffScans(before: ScanJson, after: ScanJson): DiffResult {
  const beforeKeys = new Map(before.findings.map((f) => [key(f), f]));
  const afterKeys = new Map(after.findings.map((f) => [key(f), f]));
  const added = [...afterKeys.values()].filter((f) => !beforeKeys.has(key(f)));
  const removed = [...beforeKeys.values()].filter((f) => !afterKeys.has(key(f)));
  const unchanged = [...afterKeys.values()].filter((f) => beforeKeys.has(key(f))).length;
  return { added, removed, unchanged };
}

export function maxSeverity(findings: Finding[]): Severity | null {
  let best: Severity | null = null;
  for (const f of findings) {
    if (!best || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best]) best = f.severity;
  }
  return best;
}
