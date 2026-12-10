import fs from "node:fs";
import path from "node:path";
import type { Finding } from "./types.js";
import { shaLikeFingerprint } from "./util.js";

/**
 * Suppression directives.
 *
 * IMPORTANT distinction (learned in the sibling repo):
 *  - OWN-LINE directive: the whole trimmed line is a comment containing the
 *    directive, e.g. `# iac-guard:ignore TF-010 intentional` → applies to the
 *    NEXT line.
 *  - TRAILING directive: the directive sits after code on a content line,
 *    e.g. `acl = "public-read" # iac-guard:ignore TF-001 reason` → applies to
 *    ITS OWN line only.
 * Conflating the two silently hides the following line for trailing cases.
 *
 * Dockerfile uses `# iac-guard:ignore RULE_ID` (own-line and trailing).
 */
const DIRECTIVE = /iac-guard:ignore\s+([A-Z][A-Z0-9]{1,6}-\d{3})(?:\s+(\S[^\n]*))?/;

export interface SuppressionMap {
  /** file → set of `${ruleId}:${line}` suppressed. */
  byFile: Map<string, Set<string>>;
}

export function collectSuppressions(file: string, lines: string[]): SuppressionMap {
  const set = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed.includes("iac-guard:ignore")) continue;
    const isOwnLine = trimmed.startsWith("#");
    const m = DIRECTIVE.exec(trimmed);
    if (!m) continue;
    const ruleId = m[1];
    if (isOwnLine) {
      // Own-line directives suppress the NEXT line.
      const target = i + 2; // 1-based next line
      set.add(`${ruleId}:${target}`);
    } else {
      // Trailing directives suppress their OWN line.
      set.add(`${ruleId}:${i + 1}`);
    }
  }
  return { byFile: new Map([[file, set]]) } as SuppressionMap;
}

export function mergeSuppressions(maps: SuppressionMap[]): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const m of maps) {
    for (const [file, set] of m.byFile) {
      if (!out.has(file)) out.set(file, new Set());
      for (const key of set) out.get(file)!.add(key);
    }
  }
  return out;
}

export function isSuppressed(sup: Map<string, Set<string>>, f: Finding): boolean {
  return sup.get(f.file)?.has(`${f.ruleId}:${f.line}`) === true;
}

// ---------- baseline ----------

export interface BaselineEntry {
  ruleId: string;
  file: string;
  fingerprint: string;
}

export interface Baseline {
  version: 1;
  entries: BaselineEntry[];
}

export function fingerprintOf(f: Finding): string {
  return shaLikeFingerprint([f.ruleId, f.file, f.snippet.replace(/\s+/g, " "), f.resource ?? ""]);
}

export function loadBaseline(file: string): Baseline | null {
  const abs = path.resolve(file);
  if (!fs.existsSync(abs)) return null;
  try {
    const data = JSON.parse(fs.readFileSync(abs, "utf8")) as Baseline;
    if (data.version === 1 && Array.isArray(data.entries)) return data;
  } catch {
    /* malformed baseline → treated as absent */
  }
  return null;
}

export function applyBaseline(findings: Finding[], baseline: Baseline | null): { kept: Finding[]; baselined: number } {
  if (!baseline) return { kept: findings, baselined: 0 };
  const set = new Set(baseline.entries.map((e) => e.fingerprint));
  const kept = findings.filter((f) => !set.has(fingerprintOf(f)));
  return { kept, baselined: findings.length - kept.length };
}

export function writeBaseline(file: string, findings: Finding[]): void {
  const entries = findings.map((f) => ({ ruleId: f.ruleId, file: f.file, fingerprint: fingerprintOf(f) }));
  fs.writeFileSync(file, JSON.stringify({ version: 1, entries }, null, 2) + "\n", "utf8");
}
