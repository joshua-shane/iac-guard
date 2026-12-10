import { parseAllDocuments } from "yaml";
import type { YamlDoc } from "../types.js";

interface CfnTag {
  tag: string;
  resolve: (value: unknown) => unknown;
}

/**
 * CloudFormation short-form intrinsics (!Ref, !Sub, ...) are unknown tags to a
 * strict YAML parser. Map each to `{ "!Tag": value }` so rules can treat them
 * as opaque references without failing the document.
 */
const CFN_TAGS = [
  "Ref", "Sub", "GetAtt", "Join", "Select", "Split", "FindInMap", "If", "Equals",
  "Not", "And", "Or", "ImportValue", "Base64", "Cidr", "Transform", "GetAZs", "Condition",
];

const cfnTags: CfnTag[] = CFN_TAGS.map((name) => ({
  tag: `!${name}`,
  resolve: (value: unknown) => ({ [`!${name}`]: value }),
}));

export interface YamlParseOutcome {
  docs: YamlDoc[];
  /** True when at least one document failed to parse. */
  hadErrors: boolean;
  firstError?: string;
  /** True when the file contains Helm/Ansible-style template expressions. */
  templated: boolean;
}

/**
 * Parse a (possibly multi-document) YAML file. Node ranges returned by the
 * `yaml` package are absolute offsets into the whole source, so per-document
 * line resolution falls out naturally once we index the file's lines once.
 */
export function parseYamlFile(content: string): YamlParseOutcome {
  const templated = /\{\{[-\s/#]|}}/.test(content) || /(^|\n)\{[%{]/.test(content);
  let docsRaw: ReturnType<typeof parseAllDocuments>;
  try {
    docsRaw = parseAllDocuments(content, { prettyErrors: true, strict: false, customTags: cfnTags });
  } catch (e) {
    return { docs: [], hadErrors: true, firstError: String((e as Error).message), templated };
  }
  const docs: YamlDoc[] = [];
  let hadErrors = false;
  let firstError: string | undefined;
  // Templated files make the yaml package emit a console.warn during toJS
  // (collection keys stringified). Silence it locally; classification still
  // records the file as skipped-with-note.
  const warnBefore = console.warn;
  if (templated) console.warn = () => {};
  try {
    for (const d of docsRaw) {
      if (d.errors.length > 0) {
        hadErrors = true;
        firstError ??= d.errors[0].message;
      }
      if (d.contents === null) continue; // empty document
      let value: unknown = null;
      try {
        value = d.toJS({ maxAliasCount: 10000 });
      } catch (e) {
        hadErrors = true;
        firstError ??= String((e as Error).message);
        continue;
      }
      const range = d.contents.range as [number, number] | undefined;
      docs.push({ value, start: range ? range[0] : 0, doc: d });
    }
  } finally {
    console.warn = warnBefore;
  }
  return { docs, hadErrors, firstError, templated };
}

/** Is this parsed YAML document a Kubernetes manifest (apiVersion + kind)? */
export function isKubernetesDoc(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  return typeof value.apiVersion === "string" && typeof value.kind === "string";
}

/** Is this parsed YAML document a CloudFormation template? */
export function isCloudFormationDoc(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  if (typeof value.AWSTemplateFormatVersion === "string" || typeof value.Transform === "string") return true;
  if (isPlainObject(value.Resources)) {
    const vals = Object.values(value.Resources);
    if (vals.some((r) => isPlainObject(r) && typeof r.Type === "string" && (r.Type.startsWith("AWS::") || r.Type.includes("::")))) {
      return true;
    }
  }
  return false;
}

/**
 * Position of the node at `path` within doc `i`, as an absolute source offset.
 * Falls back to the document start offset when the exact node is missing.
 */
export function yamlOffsetAt(doc: YamlDoc, path: (string | number)[]): number {
  const d = doc.doc as { getIn?: (p: (string | number)[], keep: boolean) => { range?: [number, number] } | undefined };
  try {
    const n = d.getIn?.(path, true);
    if (n?.range) return n.range[0];
  } catch {
    /* fall through */
  }
  return doc.start;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
