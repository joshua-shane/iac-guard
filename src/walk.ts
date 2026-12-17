import fs from "node:fs";
import path from "node:path";
import type { DiscoveredFile } from "./types.js";
import { globMatch, relPath } from "./util.js";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".cache", "__pycache__", ".venv", "vendor"]);

export type NameHint = DiscoveredFile["hint"];

export function hintFor(absPath: string): NameHint {
  const base = path.basename(absPath).toLowerCase();
  const ext = path.extname(base);
  // path.extname keeps its leading dot, so the old bare "containerfile" test
  // could never fire and every Podman/buildah Containerfile went unscanned.
  if (
    base === "dockerfile" || base === "containerfile" ||
    base.startsWith("dockerfile.") || base.startsWith("containerfile.") ||
    base.endsWith(".dockerfile") || base.endsWith(".containerfile")
  ) {
    return "dockerfile";
  }
  if (ext === ".tf" || ext === ".tf.json" || base.endsWith(".tf.json")) return "terraform";
  if (ext === ".yaml" || ext === ".yml") return "yaml";
  if (ext === ".json") return "json";
  return "other";
}

/** Recursively discover candidate IaC files under a root file or directory. */
export function discoverFiles(root: string, ignoreGlobs: string[]): DiscoveredFile[] {
  const out: DiscoveredFile[] = [];
  const stat = fs.statSync(root);
  const base = stat.isDirectory() ? root : path.dirname(root);
  const visit = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith(".") && entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      const hint = hintFor(abs);
      if (hint === "other") continue;
      const rel = relPath(base, abs);
      if (ignoreGlobs.some((g) => globMatch(g, rel))) continue;
      out.push({ absPath: abs, relPath: rel, hint });
    }
  };
  if (stat.isDirectory()) visit(root);
  else {
    const rel = relPath(base, root);
    if (!ignoreGlobs.some((g) => globMatch(g, rel))) {
      out.push({ absPath: root, relPath: rel, hint: hintFor(root) });
    }
  }
  return out.sort((a, b) => a.relPath.localeCompare(b.relPath));
}
