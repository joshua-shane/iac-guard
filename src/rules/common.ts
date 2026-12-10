import type { RuleContext, TfBlock, YamlDoc } from "../types.js";
import { isPlainObject } from "../parse/yaml.js";
import { escapeRe } from "../parse/terraform.js";

/** hcl2json returns attribute values as arrays; unwrap the first scalar. */
export function scalar(v: unknown): string | number | boolean | null {
  const first = asList(v)[0];
  if (first === undefined) return null;
  if (typeof first === "string" || typeof first === "number" || typeof first === "boolean") return first;
  return null;
}

export function asList(v: unknown): unknown[] {
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : [v];
}

/** Nested blocks inside a body, e.g. `ingress { ... }` or `ingress = [{...}]`. */
export function bodies(body: Record<string, unknown>, key: string): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const item of asList(body[key])) {
    if (isPlainObject(item)) out.push(item);
  }
  return out;
}

export function str(v: unknown): string {
  const s = scalar(v);
  return s === null ? "" : String(s);
}

export function toNum(v: unknown): number | null {
  const s = scalar(v);
  if (s === null) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

export function strList(v: unknown): string[] {
  return asList(v)
    .map((x) => (Array.isArray(x) ? x.map(String) : [String(x)]))
    .flat()
    .filter((x) => x !== "");
}

export function blockName(b: TfBlock): string {
  return b.labels.length > 1 ? `${b.labels[0]}.${b.labels[1]}` : b.labels[0] ?? b.blockType;
}

/**
 * Locate a value inside a Terraform block's source and return its line,
 * constrained to the block's brace range (1-based, inclusive). Falls back to
 * the block header line — never guesses outside the block.
 */
export function findInBlock(ctx: RuleContext, b: TfBlock, needle: string): { line: number; column?: number } {
  if (b.line === 0) return { line: 1 }; // plan mode: no source positions
  const from = b.line;
  const to = b.endLine > 0 ? b.endLine : ctx.lines.length;
  const hit = ctx.findLine(needle, from, to);
  if (hit > 0) {
    const col = (ctx.lines[hit - 1] ?? "").indexOf(needle);
    return { line: hit, column: col >= 0 ? col + 1 : undefined };
  }
  return { line: from };
}

// ---------- Terraform expression / JSON helpers ----------

const INTERP_RE = /\$\{|\{\{|%\{/;

/** True if value is (or contains) an unresolved interpolation/reference. */
export function hasInterpolation(v: unknown): boolean {
  return INTERP_RE.test(String(v ?? ""));
}

export interface PolicyScan {
  actions: string[];
  resources: string[];
  principals: string[];
}

/**
 * Extract Action/Resource/Principal entries from an IAM/bucket policy value that may be:
 *  - a literal JSON string,
 *  - `jsonencode({...})` (hcl2json renders it as "${jsonencode({...})}"),
 *  - an already-decoded HCL object/array.
 * Deny statements are skipped (a `Principal:"*" + Effect:Deny` block is the AWS
 * recommended guardrail, not an exposure). Unparseable text falls back to a
 * linear scan that still respects the nearest preceding Effect keyword.
 */
export function scanPolicy(value: unknown): PolicyScan {
  const found: PolicyScan = { actions: [], resources: [], principals: [] };
  const raw = String(scalar(value) ?? "").trim();
  if (!raw) return found;

  let parsed: unknown = null;
  if (raw.startsWith("{") || raw.startsWith("[")) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }
  }
  const jsonencodeMatch = /^\$\{jsonencode\(([\s\S]*)\)\}$/.exec(raw);
  if (!parsed && jsonencodeMatch) {
    parsed = tryParseHclObject(jsonencodeMatch[1]);
  }
  if (parsed) {
    collectPolicyKeys(parsed, found);
    return found;
  }
  // Regex fallback for text we cannot JSON-ify (interpolations, mixed syntax).
  regexPolicyStrings(raw, found);
  return found;
}

/** Convert an HCL-ish object literal (bare keys, `=` assignment) toward JSON, then parse. */
function tryParseHclObject(text: string): unknown {
  let s = text.trim();
  s = s.replace(/([{,]\s*)([A-Za-z_][A-Za-z0-9_-]*)(\s*[=:])\s*/g, '$1"$2":');
  s = s.replace(/(\[|,)\s*([A-Za-z_][A-Za-z0-9_-]*)\s*=/g, '$1"$2":');
  s = s.replace(/(\{|,)\s*([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*/g, '$1"$2": ');
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

const POLICY_KEYS = new Set(["Action", "NotAction", "Resource", "NotResource", "Principal", "NotPrincipal"]);

function collectPolicyKeys(node: unknown, out: PolicyScan): void {
  if (Array.isArray(node)) {
    for (const n of node) collectPolicyKeys(n, out);
    return;
  }
  if (!isPlainObject(node)) return;
  const effect = typeof node.Effect === "string" ? node.Effect.toLowerCase() : null;
  if (effect !== null) {
    // Statement node: only Allow statements are exposures.
    if (effect === "allow") collectKeysWithin(node, out);
    return;
  }
  for (const v of Object.values(node)) collectPolicyKeys(v, out);
}

function collectKeysWithin(node: unknown, out: PolicyScan): void {
  if (Array.isArray(node)) {
    for (const n of node) collectKeysWithin(n, out);
    return;
  }
  if (!isPlainObject(node)) return;
  for (const [k, v] of Object.entries(node)) {
    if (POLICY_KEYS.has(k)) {
      const flat = flattenStrings(v);
      const bucket =
        k.startsWith("Action") || k === "NotAction"
          ? out.actions
          : k.startsWith("Resource") || k === "NotResource"
            ? out.resources
            : out.principals;
      bucket.push(...flat);
    } else {
      collectKeysWithin(v, out);
    }
  }
}

function flattenStrings(v: unknown): string[] {
  if (typeof v === "string") return [v];
  if (typeof v === "number" || typeof v === "boolean") return [String(v)];
  if (Array.isArray(v)) return v.map(flattenStrings).flat();
  if (isPlainObject(v)) return Object.values(v).map(flattenStrings).flat();
  return [];
}

function regexPolicyStrings(text: string, out: PolicyScan): void {
  // Linear pass: track the nearest preceding Effect value; a wildcard counts
  // only under Effect:Allow (or when no Effect appears before it).
  const re =
    /"(Effect|Action|NotAction|Resource|NotResource|Principal|NotPrincipal)"\s*[=:]\s*("[^"]*"|\[[^\]]*\]|\{[^}]*\}|[A-Za-z]+)|(Effect|Action|NotAction|Resource|NotResource|Principal|NotPrincipal)\s*[=:]\s*("[^"]*"|\[[^\]]*\]|\{[^}]*\}|[A-Za-z]+)/g;
  let effect = "allow";
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const key = m[1] ?? m[3];
    const value = m[2] ?? m[4] ?? "";
    if (key === "Effect") {
      effect = value.toLowerCase().includes("allow") ? "allow" : "deny";
      continue;
    }
    if (effect !== "allow") continue;
    const strings = value.startsWith('"')
      ? [value.slice(1, -1)]
      : (value.match(/"((?:[^"\\]|\\.)*)"/g) ?? []).map((s) => s.slice(1, -1));
    if (/Action/i.test(key)) out.actions.push(...strings);
    else if (/Resource/i.test(key)) out.resources.push(...strings);
    else out.principals.push(...strings);
  }
}

export function isWildcard(s: string): boolean {
  return s.trim() === "*";
}

// ---------- CIDR / ports ----------

export function isOpenCidr(cidr: string): boolean {
  const c = cidr.trim();
  return c === "0.0.0.0/0";
}

export function isIpv6Open(cidr: string): boolean {
  const c = cidr.trim();
  return c === "::/0" || c === "::0/0";
}

export function isAdminPort(from: number | null, to: number | null): boolean {
  if (from === null || to === null) return false;
  for (const p of [22, 3389]) {
    if (from <= p && (to >= p || to === 0)) return true;
  }
  // from=0,to=0 in TF means "all ports" for protocols tcp/udp.
  if (from === 0 && to === 65535) return true;
  return false;
}

// ---------- Kubernetes walking ----------

export interface PodRef {
  /** Path (for yamlPos) to the object containing the spec. */
  metaPath: (string | number)[];
  /** Path to the PodSpec object. */
  specPath: (string | number)[];
  /** Pod kind name for messages. */
  kind: string;
  /** metadata.name if present. */
  name: string;
  spec: Record<string, unknown>;
}

export interface ContainerRef extends PodRef {
  containerPath: (string | number)[];
  container: Record<string, unknown>;
  initContainer: boolean;
}

const WORKLOAD_SPEC: Record<string, (doc: Record<string, unknown>) => Record<string, unknown> | null> = {
  Pod: (d) => (isPlainObject(d.spec) ? d.spec : null),
  Deployment: (d) => podTemplateSpec(d),
  StatefulSet: (d) => podTemplateSpec(d),
  DaemonSet: (d) => podTemplateSpec(d),
  ReplicaSet: (d) => podTemplateSpec(d),
  ReplicationController: (d) => podTemplateSpec(d),
  Job: (d) => podTemplateSpec(d),
};

function podTemplateSpec(d: Record<string, unknown>): Record<string, unknown> | null {
  if (!isPlainObject(d.spec) || !isPlainObject(d.spec.template) || !isPlainObject(d.spec.template.spec)) return null;
  return d.spec.template.spec;
}

/** Iterate every container + initContainer of every pod spec in a document. */
export function eachContainer(doc: YamlDoc, cb: (c: ContainerRef) => void): void {
  eachPodSpec(doc, cb);
}

function eachPodSpec(doc: YamlDoc, cb: (c: ContainerRef) => void): PodRef[] {
  const value = doc.value;
  if (!isPlainObject(value) || typeof value.kind !== "string") return [];
  const meta = isPlainObject(value.metadata) ? value.metadata : {};
  const name = String(meta.name ?? "(unnamed)");
  const refs: PodRef[] = [];
  const kind = value.kind;

  if (kind === "CronJob") {
    // spec.jobTemplate.spec.template.spec
    const spec = (((value.spec ?? {}) as Record<string, unknown>).jobTemplate ?? {}) as Record<string, unknown>;
    const tmpl = ((spec.spec ?? {}) as Record<string, unknown>).template ?? {};
    const podSpec = (tmpl as Record<string, unknown>).spec;
    if (isPlainObject(podSpec)) {
      refs.push({ metaPath: ["metadata"], specPath: ["spec", "jobTemplate", "spec", "template", "spec"], kind, name, spec: podSpec });
    }
  } else {
    const fn = WORKLOAD_SPEC[kind];
    if (fn) {
      const podSpec = fn(value);
      if (podSpec) {
        const prefix = kind === "Pod" ? ["spec"] : kind === "Job" ? ["spec", "template", "spec"] : ["spec", "template", "spec"];
        refs.push({ metaPath: ["metadata"], specPath: prefix, kind, name, spec: podSpec });
      }
    }
  }

  for (const ref of refs) {
    for (const key of ["containers", "initContainers"] as const) {
      const list = Array.isArray(ref.spec[key]) ? (ref.spec[key] as unknown[]) : [];
      list.forEach((c, idx) => {
        if (!isPlainObject(c)) return;
        cb({ ...ref, containerPath: [...ref.specPath, key, idx], container: c, initContainer: key === "initContainers" });
      });
    }
  }
  return refs;
}

export function podSpecRefs(doc: YamlDoc): PodRef[] {
  const refs: PodRef[] = [];
  const collector = (c: ContainerRef): void => {
    if (!refs.includes(c)) refs.push(c);
  };
  // eachPodSpec pushes container-level refs; dedupe on specPath.
  const seen = new Set<string>();
  eachPodSpec(doc, (c) => {
    const key = JSON.stringify(c.specPath);
    if (!seen.has(key)) {
      seen.add(key);
      collector(c);
    }
  });
  return refs;
}

export function eachPodSpecRef(doc: YamlDoc): PodRef[] {
  return podSpecRefs(doc);
}

export function posOf(ctx: RuleContext, docIndex: number, path: (string | number)[]): { line: number; column?: number } {
  const p = ctx.yamlPos(docIndex, path);
  return p ? { line: p.line, column: p.column } : { line: 1 };
}

export function resourceLabel(ref: { kind: string; name: string }): string {
  return `${ref.kind}/${ref.name}`;
}
