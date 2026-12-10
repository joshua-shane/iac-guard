import fs from "node:fs";
import path from "node:path";
import type { Severity } from "./types.js";

export interface Config {
  failOn?: Severity;
  format?: "table" | "json" | "sarif";
  onlyRules?: string[];
  excludeRules?: string[];
  ignore?: string[];
  baseline?: string;
  quiet?: boolean;
  color?: boolean;
}

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

export function loadConfig(file: string): Config {
  const abs = path.resolve(file);
  if (!fs.existsSync(abs)) {
    throw new Error(`config file not found: ${file}`);
  }
  const raw = fs.readFileSync(abs, "utf8");
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    throw new Error(`config file is not valid JSON: ${file} (${String((e as Error).message)})`);
  }
  if (typeof data !== "object" || data === null) throw new Error(`config file must be a JSON object: ${file}`);
  const c = data as Record<string, unknown>;
  if (c.failOn !== undefined && !SEVERITIES.has(String(c.failOn))) throw new Error(`config failOn must be one of critical|high|medium|low|info`);
  return {
    failOn: c.failOn as Severity | undefined,
    format: c.format as Config["format"],
    onlyRules: Array.isArray(c.onlyRules) ? (c.onlyRules as string[]) : undefined,
    excludeRules: Array.isArray(c.excludeRules) ? (c.excludeRules as string[]) : undefined,
    ignore: Array.isArray(c.ignore) ? (c.ignore as string[]) : undefined,
    baseline: typeof c.baseline === "string" ? c.baseline : undefined,
    quiet: typeof c.quiet === "boolean" ? c.quiet : undefined,
    color: typeof c.color === "boolean" ? c.color : undefined,
  };
}
