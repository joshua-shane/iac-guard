/** Shared finding schema and rule contracts for iac-guard. */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type Confidence = "high" | "medium" | "low";

export type FileKind = "dockerfile" | "kubernetes" | "terraform" | "cloudformation" | "plan";

/** A single detected issue. `file` is always repo-relative (forward slashes). */
export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  column?: number;
  snippet: string;
  description: string;
  remediation: string;
  referenceUrl: string;
  confidence: Confidence;
  /** Resource identity used to group output, e.g. `aws_s3_bucket.logs`. */
  resource?: string;
}

/** Dockerfile instruction model produced by the Dockerfile parser. */
export interface DockerInstruction {
  /** 1-based line of the instruction's first physical line. */
  line: number;
  directive: string;
  args: string[];
  /** Full raw text (continuations joined) for snippet generation. */
  raw: string;
  stage: number;
}

export interface DockerfileModel {
  instructions: DockerInstruction[];
  hasUserInstruction: boolean;
  /** Final USER directive runs as root (or literal 0). */
  runsAsRoot: boolean;
}

/** Normalised Terraform block (from HCL JSON or a `terraform show -json` plan). */
export interface TfBlock {
  /** e.g. resource, provider, variable, module, data, output. */
  blockType: string;
  /** e.g. ["aws_s3_bucket","b"] for resource; ["aws"] for provider. */
  labels: string[];
  /** hcl2json-style body object. */
  body: Record<string, unknown>;
  /** 1-based line of the block header in source (0 = unknown, plan mode). */
  line: number;
  /** 1-based line where the block ends in source (0 = unknown). */
  endLine: number;
}

export interface TerraformModel {
  blocks: TfBlock[];
  /** Set when the HCL parser failed; engine emits an info finding instead of crashing. */
  parseError?: string;
}

/** One YAML document in a possibly multi-document file. */
export interface YamlDoc {
  /** Plain JS value of the whole document. */
  value: unknown;
  /** Absolute char offset where this document starts (0-based). */
  start: number;
  /** Underlying `yaml` Document for node-range lookups (opaque to rules). */
  doc: unknown;
}

/** Context handed to every rule check. */
export interface RuleContext {
  file: string;
  kind: FileKind;
  lines: string[];
  docker?: DockerfileModel;
  tf?: TerraformModel;
  yaml?: { docs: YamlDoc[] };
  /** Emit a finding for this file. Line is 1-based. */
  report(f: FindingInput): void;
  /** Resolve an absolute character offset in the file to 1-based line/column. */
  positionAt(offset: number): { line: number; column: number };
  /**
   * Offset of the yaml node at `path` inside document `docIndex`.
   * Multi-document offsets are absolute, so the returned line is already correct.
   */
  yamlPos(docIndex: number, path: (string | number)[]): { line: number; column: number } | null;
  /** First line in [from,to] whose text contains `needle`; returns 1-based line or -1. */
  findLine(needle: string, from?: number, to?: number): number;
}

export interface FindingInput {
  ruleId: string;
  line: number;
  column?: number;
  offset?: number;
  snippet?: string;
  resource?: string;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  kinds: FileKind[];
  description: string;
  /** Markdown remediation guidance; must contain a corrected code block. */
  remediation: string;
  referenceUrl: string;
  confidence: Confidence;
  /** True when the rule is meaningfully evaluated against `terraform show -json` plans. */
  planMode?: boolean;
  check(ctx: RuleContext): void;
}

export interface DirFileInfo {
  file: string;
  kind: FileKind;
  lines: string[];
  yaml?: { docs: YamlDoc[] };
}

/** Directory-level rule: sees every parsed file at once (e.g. missing NetworkPolicy). */
export interface DirRule {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  referenceUrl: string;
  confidence: Confidence;
  /** report(file, docIndex, yamlPath, resource) — the engine resolves the exact node line. */
  check(files: DirFileInfo[], report: (file: string, docIndex: number, path: (string | number)[], resource: string) => void): void;
}

export interface DiscoveredFile {
  /** Absolute path. */
  absPath: string;
  /** Repo-relative path with forward slashes. */
  relPath: string;
  /** Name-based hint before content classification. */
  hint: "dockerfile" | "terraform" | "yaml" | "json" | "other";
}

export interface ParsedFile {
  absPath: string;
  relPath: string;
  kind: FileKind | "skipped";
  skipNote?: string;
  content: string;
  lines: string[];
  docker?: DockerfileModel;
  tf?: TerraformModel;
  yaml?: { docs: YamlDoc[] };
}

export interface ScanOptions {
  failOn: Severity;
  onlyRules?: string[];
  excludeRules?: string[];
  ignoreGlobs?: string[];
  baselineFile?: string;
  quiet?: boolean;
}

export interface ScanResult {
  root: string;
  findings: Finding[];
  skipped: { file: string; note: string }[];
  filesScanned: number;
}
