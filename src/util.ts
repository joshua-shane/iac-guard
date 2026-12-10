import path from "node:path";

export const VERSION = "0.1.0";

/** Build 0-based line-start offsets for an offset→position index. */
export function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") starts.push(i + 1);
  }
  return starts;
}

/** Resolve an absolute char offset to 1-based line and column using binary search. */
export function offsetToPosition(text: string, starts: number[], offset: number): { line: number; column: number } {
  const clamped = Math.max(0, Math.min(offset, text.length));
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= clamped) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: clamped - starts[lo] + 1 };
}

export function snippetAt(lines: string[], line: number, max = 160): string {
  const raw = lines[line - 1] ?? "";
  const trimmed = raw.trim();
  return trimmed.length > max ? trimmed.slice(0, max - 1) + "…" : trimmed;
}

/** Very small glob matcher: supports **, *, ? on /-normalised paths. */
export function globMatch(glob: string, relPath: string): boolean {
  const g = glob.replace(/\\/g, "/");
  const p = relPath.replace(/\\/g, "/");
  const re = new RegExp(
    "^" +
      g
        .split("**")
        .map((part) =>
          part
            .replace(/[.+^${}()|[\]\\]/g, "\\$&")
            .replace(/\*/g, "[^/]*")
            .replace(/\?/g, "[^/]")
        )
        .join(".*") +
      "$"
  );
  return re.test(p);
}

/** Repo-relative display path with forward slashes. */
export function relPath(root: string, abs: string): string {
  return path.relative(root, abs).split(path.sep).join("/");
}

/**
 * Secret-shaped literal test. Key must look secret-ish; value must be a literal
 * (no interpolation, not empty, not an obvious placeholder). Shared by the
 * Dockerfile, Kubernetes and Terraform rules so behaviour stays consistent.
 */
const SECRET_KEY_RE =
  /(^|[^A-Za-z0-9])(password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|accesskey|auth[_-]?credential|credential|client[_-]?secret|private[_-]?key)([^A-Za-z0-9]|$)/i;
const PLACEHOLDER_RE =
  /^(changeme|placeholder|replace[_-]?me|none|null|false|true|0|<.*>|\{\{.*\}\}|\$\{.*\}|%(s|d|\()|\$\(?|.*REPLACE_ME.*)$/i;
/** Value must be at least this long to count as a literal secret candidate. */
const MIN_SECRET_LEN = 3;

export function keyLooksSecret(key: string): boolean {
  return SECRET_KEY_RE.test(key);
}

export function isSecretLiteral(value: string): boolean {
  if (value.length < MIN_SECRET_LEN) return false;
  const v = value.trim();
  if (v.startsWith("${") || v.startsWith("{{") || v.startsWith("$(")) return false; // interpolation
  if (PLACEHOLDER_RE.test(v)) return false;
  if (/^var\./.test(v) || /^local\./.test(v) || v.includes("data.")) return false;
  return true;
}

/** Credential-shaped formats (never embed real ones anywhere in this repo). */
export const VALUE_SHAPE_RE =
  /(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|[A-Za-z0-9+/]{40,}={0,2})/;

export function shaLikeFingerprint(parts: string[]): string {
  // Cheap stable fingerprint for baseline entries (no crypto needed, offline-safe).
  return parts
    .join("|")
    .toLowerCase()
    .replace(/[^a-z0-9|]/g, "")
    .slice(0, 200);
}

export function severityRank(s: string): number {
  const order = ["info", "low", "medium", "high", "critical"];
  const i = order.indexOf(s);
  return i === -1 ? -1 : i;
}

export function fmtRel(from: string, to: string): string {
  return path.relative(from, to) || ".";
}
