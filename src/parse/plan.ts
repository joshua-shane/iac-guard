import type { TerraformModel, TfBlock } from "../types.js";
import { isPlainObject } from "./yaml.js";

/**
 * Convert `terraform show -json` output into the same TerraformModel shape used
 * by source-mode rules, so plan-evaluated values (defaults resolved, modules
 * expanded) drive the findings. Only `planned_values` is used; rules that need
 * HCL syntax context (e.g. jsonencode form detection) behave slightly
 * differently and are documented per rule.
 */
export function parsePlanJson(json: unknown): TerraformModel {
  if (!isPlainObject(json)) return { blocks: [], parseError: "plan file is not a JSON object" };
  const planned = json.planned_values;
  if (!isPlainObject(planned) || !isPlainObject(planned.root_module)) {
    return { blocks: [], parseError: "plan file lacks planned_values.root_module (is this `terraform show -json` output?)" };
  }
  const blocks: TfBlock[] = [];
  walkModule(planned.root_module, blocks);
  return { blocks };
}

function walkModule(mod: Record<string, unknown>, blocks: TfBlock[]): void {
  const resources = Array.isArray(mod.resources) ? mod.resources : [];
  for (const r of resources) {
    if (!isPlainObject(r)) continue;
    const type = String(r.type ?? "");
    const name = String(r.name ?? r.address ?? "resource");
    const values = isPlainObject(r.values) ? r.values : {};
    blocks.push({
      blockType: "resource",
      labels: [type, name],
      body: normalizeBody(values),
      line: 0,
      endLine: 0,
    });
  }
  const children = Array.isArray(mod.child_modules) ? mod.child_modules : [];
  for (const c of children) {
    if (isPlainObject(c)) walkModule(c, blocks);
  }
}

/** Wrap plain object attribute values so nested-block rules see hcl2json shape. */
function normalizeBody(values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(values)) {
    if (v === null || v === undefined) continue;
    out[k] = v;
  }
  return out;
}
