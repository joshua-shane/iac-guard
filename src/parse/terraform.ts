import { parse as hcl2jsonParse } from "@cdktf/hcl2json";
import type { TerraformModel, TfBlock } from "../types.js";
import { isPlainObject } from "./yaml.js";

/**
 * Parse a .tf file into normalised TfBlocks. Degrades gracefully: if the HCL
 * parser rejects the file we return `parseError` and the engine emits a single
 * info finding rather than crashing the scan.
 */
export async function parseTerraformFile(content: string, filename: string): Promise<TerraformModel> {
  let json: Record<string, unknown>;
  try {
    json = await hcl2jsonParse(filename, content);
  } catch (e) {
    return { blocks: [], parseError: String((e as Error).message ?? e).split("\n")[0] };
  }
  const lines = content.split(/\r?\n/);
  const blocks: TfBlock[] = [];
  for (const [section, node] of Object.entries(json)) {
    collectBlocks(section, node, [], blocks, lines);
  }
  return { blocks };
}

/**
 * hcl2json nests labelled blocks as maps (key = label) and attributes/bodies as
 * arrays of objects. Descend map levels collecting labels until we reach an
 * array whose plain-object entries are block bodies.
 */
function collectBlocks(
  blockType: string,
  node: unknown,
  labels: string[],
  out: TfBlock[],
  lines: string[]
): void {
  if (Array.isArray(node)) {
    for (const el of node) {
      if (isPlainObject(el)) {
        out.push(makeBlock(blockType, labels, el, lines));
      }
    }
    return;
  }
  if (isPlainObject(node)) {
    for (const [key, child] of Object.entries(node)) {
      collectBlocks(blockType, child, [...labels, key], out, lines);
    }
  }
}

function makeBlock(blockType: string, labels: string[], body: Record<string, unknown>, lines: string[]): TfBlock {
  const { line, endLine } = locateBlock(lines, blockType, labels);
  return { blockType, labels, body, line, endLine };
}

/** Find `blockType "label" "label2" {` in source and balance braces for the end line. */
function locateBlock(lines: string[], blockType: string, labels: string[]): { line: number; endLine: number } {
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i];
    if (t.trimStart().startsWith("#")) continue;
    if (labels.length > 0 ? reSource(t, blockType, labels) : bareBlock(t, blockType)) {
      return { line: i + 1, endLine: balanceBraces(lines, i) };
    }
  }
  return { line: 1, endLine: lines.length };
}

function reSource(text: string, blockType: string, labels: string[]): boolean {
  let idx = text.indexOf(blockType);
  while (idx !== -1) {
    const rest = text.slice(idx + blockType.length);
    let ok = true;
    let cur = rest;
    for (const label of labels) {
      const m = /^\s+"((?:[^"\\]|\\.)*)"/.exec(cur);
      if (!m || m[1] !== label) {
        ok = false;
        break;
      }
      cur = cur.slice(m[0].length);
    }
    if (ok && /^\s*\{/.test(cur)) return true;
    idx = text.indexOf(blockType, idx + blockType.length);
  }
  return false;
}

function bareBlock(text: string, blockType: string): boolean {
  return new RegExp(`^\\s*${escapeRe(blockType)}\\s*(\\{|")`).test(text);
}

function balanceBraces(lines: string[], startIdx: number): number {
  let depth = 0;
  for (let i = startIdx; i < lines.length; i++) {
    const line = stripHclComments(lines[i]);
    for (const ch of line) {
      if (ch === "{") depth++;
      else if (ch === "}") depth--;
    }
    if (depth <= 0 && i >= startIdx) return i + 1;
  }
  return lines.length;
}

/** Remove // and # comments outside quoted strings, and string contents, for brace counting. */
function stripHclComments(line: string): string {
  let out = "";
  let inStr: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inStr) {
      if (ch === "\\") i++;
      else if (ch === inStr) inStr = null;
      continue; // string contents don't affect brace depth
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      continue;
    }
    if (ch === "/" && line[i + 1] === "/") break;
    if (ch === "#" && !/\$\{/.test(line.slice(0, i))) break;
    if (ch === "<" && line.slice(i, i + 5) === "<<EOF" || line.slice(i, i + 2) === "<<" ) break; // heredoc start
    out += ch;
  }
  return out;
}

export function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
