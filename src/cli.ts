#!/usr/bin/env node
import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import type { Finding, ScanOptions, ScanResult, Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { scan, scanPlan } from "./engine.js";
import { formatJson, formatSarif, formatTable } from "./formatters.js";
import { loadConfig } from "./config.js";
import { allRuleMeta } from "./registry.js";
import { VERSION } from "./util.js";
import { diffScans, loadScan, maxSeverity } from "./diff.js";
import { writeBaseline } from "./suppress.js";

const USAGE = `iac-guard ${VERSION} — infrastructure-as-code security checker

USAGE
  iac-guard [scan] [PATH]            Scan a directory or file (default: .)
  iac-guard --plan PLAN.json         Scan \`terraform show -json\` output instead of .tf sources
  iac-guard rules [--json]           List all rules (id, severity, IaC type)
  iac-guard diff BEFORE.json AFTER.json [--fail-on SEV]
                                     Compare two --json scans (PR gating)

FLAGS
  --help, -h            Show this help
  --version, -v         Print version
  --json                Shorthand for --format json
  --format FMT          table (default) | json | sarif
  --fail-on SEV         Exit 1 when findings exist at/above critical|high|medium|low|info (default medium)
  --config FILE         JSON config file (see README config table)
  --ignore GLOB         Path glob to skip (repeatable)
  --only-rule ID        Run only this rule (repeatable)
  --exclude-rule ID     Disable this rule (repeatable)
  --baseline FILE       Suppress findings matching a previously written baseline
  --write-baseline FILE Write current findings to a baseline file
  --quiet               Suppress skip notes in table output
  --no-color            Disable ANSI colors

Suppression
  YAML / Terraform:  code line, or own-line comment
    resource "x" "y" { }   # iac-guard:ignore TF-002 intentional exception
    # iac-guard:ignore TF-002 intentional exception   (applies to the NEXT line)
  Dockerfile:
    FROM alpine:latest      # iac-guard:ignore DF-003   (trailing: its own line)
    # iac-guard:ignore DF-003                          (own-line: the NEXT line)

Exit codes: 0 clean · 1 findings at/above --fail-on · 2 usage/internal error
`;

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

interface CliArgs {
  command: "scan" | "rules" | "diff" | "help";
  targets: string[];
  planFile?: string;
  format: "table" | "json" | "sarif";
  failOn?: Severity;
  config?: string;
  ignore: string[];
  only: string[];
  exclude: string[];
  baseline?: string;
  writeBaseline?: string;
  quiet: boolean;
  color: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    command: "scan",
    targets: [],
    format: "table",
    failOn: undefined,
    ignore: [],
    only: [],
    exclude: [],
    quiet: false,
    color: process.stdout.isTTY === true && process.env.NO_COLOR === undefined,
    version: false,
  };
  let i = 0;
  const positional: string[] = [];
  while (i < argv.length) {
    const a = argv[i];
    const next = (): string => {
      i++;
      const v = argv[i];
      if (v === undefined) throw new UsageError(`missing value for ${a}`);
      return v;
    };
    switch (a) {
      case "--help":
      case "-h":
        args.command = "help";
        break;
      case "--version":
      case "-v":
        args.version = true;
        break;
      case "--json":
        args.format = "json";
        break;
      case "--format": {
        const f = next();
        if (f !== "table" && f !== "json" && f !== "sarif") throw new UsageError(`unknown --format ${f} (table|json|sarif)`);
        args.format = f;
        break;
      }
      case "--fail-on": {
        const s = next() as Severity;
        if (!SEVERITIES.includes(s)) throw new UsageError(`unknown --fail-on ${s}`);
        args.failOn = s;
        break;
      }
      case "--config":
        args.config = next();
        break;
      case "--ignore":
        args.ignore.push(next());
        break;
      case "--only-rule":
        args.only.push(next());
        break;
      case "--exclude-rule":
        args.exclude.push(next());
        break;
      case "--plan":
        args.planFile = next();
        break;
      case "--baseline":
        args.baseline = next();
        break;
      case "--write-baseline":
        args.writeBaseline = next();
        break;
      case "--quiet":
        args.quiet = true;
        break;
      case "--no-color":
        args.color = false;
        break;
      case "scan":
      case "rules":
      case "diff":
        positional.unshift(a); // command token handled below
        break;
      default:
        if (a.startsWith("--")) throw new UsageError(`unknown flag ${a}`);
        positional.push(a);
    }
    i++;
  }
  if (positional[0] === "rules") args.command = "rules";
  else if (positional[0] === "diff") {
    args.command = "diff";
    args.targets = positional.slice(1);
  } else if (positional[0] === "scan") {
    args.command = "scan";
    args.targets = positional.slice(1);
  } else if (positional.length > 0) {
    args.targets = positional;
  }
  return args;
}

class UsageError extends Error {}

function mergeConfig(args: CliArgs): ScanOptions {
  let cfg: ReturnType<typeof loadConfig> = {};
  if (args.config) cfg = loadConfig(args.config);
  const failOn = (args.failOn ?? cfg.failOn ?? "medium") as Severity;
  const onlyRules = args.only.length ? args.only : cfg.onlyRules;
  const excludeRules = args.exclude.length ? args.exclude : cfg.excludeRules;
  const ignoreGlobs = args.ignore.length ? args.ignore : cfg.ignore;
  const baselineFile = args.baseline ?? cfg.baseline;
  if (cfg.format && args.format === "table" && !process.argv.includes("--json")) args.format = cfg.format;
  if (cfg.quiet && !args.quiet) args.quiet = cfg.quiet;
  if (cfg.color === false && args.color) args.color = false;
  return { failOn, onlyRules, excludeRules, ignoreGlobs, baselineFile, quiet: args.quiet };
}

export async function main(argv: string[]): Promise<number> {
  let args: CliArgs;
  try {
    args = parseArgs(argv);
  } catch (e) {
    process.stderr.write(`${USAGE}\nError: ${(e as Error).message}\n`);
    return 2;
  }
  if (args.command === "help" && argv.length > 0) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (args.version) {
    process.stdout.write(`iac-guard ${VERSION}\n`);
    return 0;
  }

  if (args.command === "rules") {
    const rules = allRuleMeta();
    if (args.format === "json") {
      process.stdout.write(JSON.stringify(rules, null, 2) + "\n");
      return 0;
    }
    for (const r of rules) {
      process.stdout.write(`${r.id}  ${r.severity.padEnd(8)} ${r.kinds.join(",").padEnd(26)} ${r.title}\n`);
    }
    process.stdout.write(`\n${rules.length} rules\n`);
    return 0;
  }

  if (args.command === "diff") {
    if (args.targets.length !== 2) {
      process.stderr.write("diff needs exactly two scan JSON files: iac-guard diff before.json after.json\n");
      return 2;
    }
    let opts: ScanOptions;
    try {
      opts = mergeConfig(args);
    } catch (e) {
      process.stderr.write(String((e as Error).message) + "\n");
      return 2;
    }
    let d;
    try {
      d = diffScans(loadScan(args.targets[0]), loadScan(args.targets[1]));
    } catch (e) {
      process.stderr.write(`diff failed: ${(e as Error).message}\n`);
      return 2;
    }
    const fmt = (fs: Finding[], label: string) => {
      process.stdout.write(`${label}: ${fs.length}\n`);
      for (const f of fs.slice(0, 50)) process.stdout.write(`  ${f.severity.padEnd(8)} ${f.ruleId.padEnd(8)} ${f.file}:${f.line} ${f.title}\n`);
      if (fs.length > 50) process.stdout.write(`  …and ${fs.length - 50} more\n`);
    };
    fmt(d.added, "NEW findings");
    fmt(d.removed, "RESOLVED findings");
    process.stdout.write(`unchanged: ${d.unchanged}\n`);
    const worst = maxSeverity(d.added);
    if (worst && SEVERITY_ORDER[worst] >= SEVERITY_ORDER[opts.failOn]) {
      process.stdout.write(`FAIL: new ${worst} finding(s) at or above --fail-on ${opts.failOn}\n`);
      return 1;
    }
    return 0;
  }

  // scan
  let opts: ScanOptions;
  try {
    opts = mergeConfig(args);
  } catch (e) {
    process.stderr.write(String((e as Error).message) + "\n");
    return 2;
  }
  const target = args.targets[0] ?? ".";
  if (!args.planFile && !fs.existsSync(path.resolve(target))) {
    process.stderr.write(`path not found: ${target}\n`);
    return 2;
  }
  let result: ScanResult;
  try {
    result = args.planFile ? await scanPlan(args.planFile, opts) : await scan(target, opts);
  } catch (e) {
    process.stderr.write(`scan error: ${(e as Error).stack ?? e}\n`);
    return 2;
  }
  if (args.writeBaseline) {
    writeBaseline(path.resolve(args.writeBaseline), result.findings);
  }
  const out =
    args.format === "json"
      ? formatJson(result)
      : args.format === "sarif"
        ? formatSarif(result, path.resolve(target))
        : formatTable(result, args.color, opts.quiet === true);
  process.stdout.write(out + "\n");
  const failing = result.findings.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[opts.failOn]);
  return failing.length > 0 ? 1 : 0;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && path.resolve(entry) === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  main(process.argv.slice(2))
    .then((code) => {
      // exitCode (not process.exit) so large redirected stdout is fully flushed.
      process.exitCode = code;
    })
    .catch((e) => {
      process.stderr.write(`internal error: ${String((e as Error).stack ?? e)}\n`);
      process.exitCode = 2;
    });
}
