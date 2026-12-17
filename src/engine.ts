import fs from "node:fs";
import path from "node:path";
import type {
  DirFileInfo,
  DirRule,
  DiscoveredFile,
  FileKind,
  Finding,
  FindingInput,
  ParsedFile,
  Rule,
  RuleContext,
  ScanOptions,
  ScanResult,
  YamlDoc,
} from "./types.js";
import { ALL_RULES, DIR_RULES } from "./registry.js";
import { discoverFiles } from "./walk.js";
import { parseDockerfile } from "./parse/dockerfile.js";
import { parseYamlFile, isKubernetesDoc, isCloudFormationDoc, yamlOffsetAt } from "./parse/yaml.js";
import { parseTerraformFile } from "./parse/terraform.js";
import { parsePlanJson } from "./parse/plan.js";
import { collectSuppressions, mergeSuppressions, isSuppressed, applyBaseline, loadBaseline } from "./suppress.js";
import { lineStarts, offsetToPosition, relPath, snippetAt } from "./util.js";
import { ruleById } from "./registry.js";

interface Classified {
  kind: FileKind;
  docs?: YamlDoc[];
}

/** The `Skipped/notable:` block renders one note per row, so errors are flattened. */
function oneLine(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

/** Classify one discovered file into a concrete kind (or skip with a note). */
function classify(f: DiscoveredFile, content: string): { cls: Classified | null; skipNote?: string; partialNote?: string; parsed: ParsedFile } {
  const base: ParsedFile = {
    absPath: f.absPath,
    relPath: f.relPath,
    kind: "skipped",
    content,
    lines: content.split(/\r?\n/),
  };
  if (f.hint === "dockerfile") {
    base.kind = "dockerfile";
    base.docker = parseDockerfile(content);
    return { cls: { kind: "dockerfile" }, parsed: base };
  }
  if (f.hint === "yaml" || (f.hint === "json" && isCfnJson(content))) {
    const outcome = parseYamlFile(content);
    if (outcome.templated && (outcome.hadErrors || !outcome.docs.length)) {
      return { cls: null, skipNote: "template file (helm/ansible expressions) — not evaluated as plain YAML", parsed: base };
    }
    if (outcome.docs.length === 0) {
      return { cls: null, skipNote: outcome.hadErrors ? `YAML parse error: ${oneLine(outcome.firstError ?? "unknown")}` : "empty YAML", parsed: base };
    }
    const k8sDocs = outcome.docs.filter((d) => isKubernetesDoc(d.value));
    const cfnDocs = outcome.docs.filter((d) => isCloudFormationDoc(d.value));
    // A skipNote means the file was not scanned; a partialNote means it was
    // scanned but coverage silently shrank, which the caller must still report.
    const partialNote = outcome.hadErrors
      ? `partial YAML parse error: ${oneLine(outcome.firstError ?? "unknown")} — only the documents that parsed were evaluated`
      : undefined;
    if (k8sDocs.length > 0) {
      base.kind = "kubernetes";
      base.yaml = { docs: k8sDocs };
      return { cls: { kind: "kubernetes", docs: k8sDocs }, partialNote, parsed: base };
    }
    if (cfnDocs.length > 0) {
      base.kind = "cloudformation";
      base.yaml = { docs: cfnDocs };
      return { cls: { kind: "cloudformation", docs: cfnDocs }, partialNote, parsed: base };
    }
    return { cls: null, skipNote: "YAML is neither Kubernetes (apiVersion+kind) nor CloudFormation (Resources/AWS::) — skipped", parsed: base };
  }
  return { cls: null, skipNote: undefined, parsed: base };
}

function isCfnJson(content: string): boolean {
  const t = content.slice(0, 2000);
  return /"Resources"\s*:/.test(t) || /"AWSTemplateFormatVersion"\s*:/.test(t);
}

/** Full directory scan. Terraform files are parsed asynchronously (WASM bridge). */
export async function scan(root: string, opts: ScanOptions): Promise<ScanResult> {
  const rootAbs = path.resolve(root);
  const files = discoverFiles(rootAbs, opts.ignoreGlobs ?? []);
  const findings: Finding[] = [];
  const skipped: ScanResult["skipped"] = [];
  const parsedFiles: ParsedFile[] = [];
  let filesScanned = 0;

  // Terraform parses first (async), everything else sync.
  const tfPre: Map<string, Awaited<ReturnType<typeof parseTerraformFile>>> = new Map();
  for (const f of files) {
    if (f.hint === "terraform") {
      const content = fs.readFileSync(f.absPath, "utf8");
      tfPre.set(f.absPath, await parseTerraformFile(content, path.basename(f.absPath)));
    }
  }

  for (const f of files) {
    const content = fs.readFileSync(f.absPath, "utf8");
    let cls: Classified | null = null;
    const result = classify(f, content);
    const parsed = result.parsed;
    cls = result.cls;
    if (f.hint === "terraform") {
      parsed.kind = "terraform";
      parsed.tf = tfPre.get(f.absPath);
      cls = { kind: "terraform" };
      if (parsed.tf?.parseError) {
        skipped.push({ file: parsed.relPath, note: `HCL parse error (degraded): ${parsed.tf.parseError}` });
        findings.push({
          id: `ENG-001@${parsed.relPath}:1`,
          ruleId: "ENG-001",
          title: "Terraform file could not be parsed",
          severity: "info",
          file: parsed.relPath,
          line: 1,
          snippet: parsed.lines[0]?.trim() ?? "",
          description: `The HCL2 parser rejected this file, so Terraform rules did not run on it: ${parsed.tf.parseError}. Fixing the syntax (or reporting it upstream) restores coverage.`,
          remediation: "Terraform syntax must be valid HCL. Validate with `terraform fmt -check` locally:\n\n```hcl\nresource \"aws_s3_bucket\" \"b\" {\n  acl = \"private\"\n}\n```",
          referenceUrl: "https://developer.hashicorp.com/terraform/language/syntax/configuration",
          confidence: "high",
          resource: path.basename(parsed.relPath),
        });
        parsedFiles.push(parsed);
        filesScanned++;
        continue; // rules skip naturally on empty blocks
      }
    } else if (result.skipNote) {
      skipped.push({ file: parsed.relPath, note: result.skipNote });
      continue;
    } else if (!cls) {
      continue;
    }
    if (result.partialNote) skipped.push({ file: parsed.relPath, note: result.partialNote });
    parsedFiles.push(parsed);
    filesScanned++;

    const activeRules = rulesFor(parsed.kind as FileKind, opts);
    for (const rule of activeRules) {
      const ctx = makeContext(parsed, rule, findings);
      try {
        rule.check(ctx);
      } catch (e) {
        skipped.push({ file: parsed.relPath, note: `rule ${rule.id} skipped on this file: ${String((e as Error).message)}` });
      }
    }
  }

  // Directory-level rules.
  const dirFiles: DirFileInfo[] = parsedFiles
    .filter((p) => p.kind !== "skipped")
    .map((p) => ({ file: p.relPath, kind: p.kind as FileKind, lines: p.lines, yaml: p.yaml }));
  const dirReports: { ruleId: string; file: string; di: number; pathArr: (string | number)[]; resource: string }[] = [];
  for (const dr of DIR_RULES) {
    if (opts.onlyRules?.length && !opts.onlyRules.includes(dr.id)) continue;
    if (opts.excludeRules?.includes(dr.id)) continue;
    dr.check(dirFiles, (file, di, p, resource) => dirReports.push({ ruleId: dr.id, file, di, pathArr: p, resource }));
  }
  for (const rep of dirReports) {
    const p = parsedFiles.find((x) => x.relPath === rep.file);
    if (!p) continue;
    const rule = ruleById(rep.ruleId);
    if (!rule) continue;
    const doc = p.yaml?.docs[rep.di];
    const offset = doc ? yamlOffsetAt(doc, rep.pathArr) : 0;
    const pos = offsetToPosition(p.content, lineStarts(p.content), offset);
    findings.push(toFinding(rule, rep.file, { ruleId: rule.id, line: pos.line, column: pos.column, resource: rep.resource }, p.lines, p.content));
  }

  // Suppressions (per-file, own-line vs trailing).
  const sup = mergeSuppressions(
    parsedFiles.map((p) => collectSuppressions(p.relPath, p.lines))
  );
  let kept = findings.filter((f) => !isSuppressed(sup, f));

  const { kept: finalFindings, baselined } = applyBaseline(kept, loadBaseline(opts.baselineFile ?? ""));
  void baselined;

  finalFindings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  // De-duplicate identical (rule,file,line,resource) reports from multi-pass rules.
  const seen = new Set<string>();
  const unique = finalFindings.filter((f) => {
    const k = `${f.ruleId}@${f.file}:${f.line}:${f.resource ?? ""}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return { root: rootAbs, findings: unique, skipped, filesScanned };
}

/** Scan a `terraform show -json` plan file, evaluating plan-capable rules. */
export async function scanPlan(planFile: string, opts: ScanOptions): Promise<ScanResult> {
  const abs = path.resolve(planFile);
  const content = fs.readFileSync(abs, "utf8");
  const rootAbs = path.dirname(abs);
  let json: unknown;
  try {
    json = JSON.parse(content);
  } catch (e) {
    return {
      root: rootAbs,
      findings: [],
      skipped: [{ file: path.basename(abs), note: `plan file is not valid JSON: ${String((e as Error).message)}` }],
      filesScanned: 0,
    };
  }
  const model = parsePlanJson(json);
  const rel = path.basename(abs);
  const parsed: ParsedFile = { absPath: abs, relPath: rel, kind: "plan", content, lines: content.split(/\r?\n/), tf: model };
  if (model.parseError) {
    return { root: rootAbs, findings: [], skipped: [{ file: rel, note: model.parseError }], filesScanned: 0 };
  }
  const findings: Finding[] = [];
  const skipped: ScanResult["skipped"] = [];
  const active = ALL_RULES.filter(
    (r) => r.kinds.includes("plan") && r.planMode === true && ruleAllowed(r.id, opts)
  );
  for (const rule of active) {
    const ctx = makeContext(parsed, rule, findings);
    try {
      rule.check(ctx);
    } catch (e) {
      skipped.push({ file: rel, note: `rule ${rule.id}: ${String((e as Error).message)}` });
    }
  }
  findings.forEach((f) => {
    f.file = rel;
  });
  findings.sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  return { root: rootAbs, findings, skipped, filesScanned: 1 };
}

function rulesFor(kind: FileKind, opts: ScanOptions): Rule[] {
  return ALL_RULES.filter((r) => r.kinds.includes(kind) && ruleAllowed(r.id, opts));
}

function ruleAllowed(id: string, opts: ScanOptions): boolean {
  if (opts.onlyRules?.length && !opts.onlyRules.includes(id)) return false;
  if (opts.excludeRules?.includes(id)) return false;
  return true;
}

function makeContext(parsed: ParsedFile, rule: Rule, sink: Finding[]): RuleContext {
  const starts = lineStarts(parsed.content);
  return {
    file: parsed.relPath,
    kind: parsed.kind as FileKind,
    lines: parsed.lines,
    docker: parsed.docker,
    tf: parsed.tf,
    yaml: rule.kinds.includes("kubernetes") || rule.kinds.includes("cloudformation") ? parsed.yaml : undefined,
    report(f: FindingInput) {
      let line = f.line;
      let column = f.column;
      if (f.offset !== undefined) {
        const pos = offsetToPosition(parsed.content, starts, f.offset);
        line = pos.line;
        column = column ?? pos.column;
      }
      if (line < 1) line = 1;
      sink.push(toFinding(rule, parsed.relPath, { ...f, line, column }, parsed.lines, parsed.content));
    },
    positionAt(offset: number) {
      const pos = offsetToPosition(parsed.content, starts, offset);
      return pos;
    },
    yamlPos(di: number, p: (string | number)[]) {
      const doc = parsed.yaml?.docs[di];
      if (!doc) return null;
      const offset = yamlOffsetAt(doc, p);
      return offsetToPosition(parsed.content, starts, offset);
    },
    findLine(needle: string, from?: number, to?: number) {
      const start = Math.max(1, from ?? 1);
      const end = Math.min(parsed.lines.length, to ?? parsed.lines.length);
      for (let i = start; i <= end; i++) {
        if (parsed.lines[i - 1].includes(needle)) return i;
      }
      return -1;
    },
  };
}

function toFinding(rule: Rule | DirRule, file: string, f: FindingInput, lines: string[], content: string): Finding {
  void content;
  return {
    id: `${f.ruleId}@${file}:${f.line}`,
    ruleId: f.ruleId,
    title: rule.title,
    severity: rule.severity,
    file,
    line: f.line,
    column: f.column,
    snippet: f.snippet ?? snippetAt(lines, f.line),
    description: rule.description,
    remediation: rule.remediation,
    referenceUrl: rule.referenceUrl,
    confidence: rule.confidence,
    resource: f.resource,
  };
}
