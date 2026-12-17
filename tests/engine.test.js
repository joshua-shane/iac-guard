import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scan } from "../dist/index.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ex = (p) => path.join(ROOT, "examples", p);
const ids = (r) => r.findings.map((f) => f.ruleId);
const opts = { failOn: "medium" };

test("dockerfile-bad triggers the core supply-chain rules", async () => {
  const r = await scan(ex("dockerfile-bad"), opts);
  for (const id of ["DF-001", "DF-004", "DF-005", "DF-006", "DF-007", "DF-008", "DF-009", "DF-010", "DF-012", "DF-013"]) {
    assert.ok(ids(r).includes(id), `expected ${id}`);
  }
});

test("dockerfile-good has zero findings", async () => {
  const r = await scan(ex("dockerfile-good"), opts);
  assert.equal(r.findings.length, 0);
});

test("k8s-bad reports container-escape primitives as critical", async () => {
  const r = await scan(ex("k8s-bad.yaml"), opts);
  assert.ok(r.findings.some((f) => f.ruleId === "K8S-001" && f.severity === "critical"));
  assert.ok(r.findings.some((f) => f.ruleId === "K8S-010" && f.snippet.includes("docker.sock")));
});

test("k8s-bad multi-document line offsets are per-document", async () => {
  const r = await scan(ex("k8s-bad.yaml"), opts);
  const binding = r.findings.find((f) => f.ruleId === "K8S-020");
  assert.ok(binding && binding.line > 100, "cluster-admin binding lives in a late document");
  const secret = r.findings.find((f) => f.ruleId === "K8S-018");
  assert.ok(secret && secret.line > binding.line, "Secret doc comes after RBAC doc");
});

test("k8s-good has zero findings (anchors resolved, no false positives)", async () => {
  const r = await scan(ex("k8s-good.yaml"), opts);
  assert.deepEqual(r.findings, []);
});

test("terraform-bad fires across aws/gcp/azure incl. jsonencode IAM", async () => {
  const r = await scan(ex("tf-bad"), opts);
  for (const id of ["TF-001", "TF-002", "TF-005", "TF-007", "TF-008", "TF-009", "TF-010", "TF-011", "TF-012", "TF-013", "TF-014", "TF-015", "TF-016", "TF-018", "TF-019", "TF-020", "TF-022"]) {
    assert.ok(ids(r).includes(id), `expected ${id}`);
  }
});

test("terraform jsonencode Policy with bare refs still flags wildcards", async () => {
  const r = await scan(ex("tf-bad/s3.tf"), opts);
  const principals = r.findings.filter((f) => f.ruleId === "TF-005");
  assert.equal(principals.length, 1);
  assert.equal(principals[0].resource, "aws_s3_bucket_policy.public");
});

test("terraform-good has zero medium+ findings", async () => {
  const r = await scan(ex("tf-good"), opts);
  const mediumPlus = r.findings.filter((f) => ["critical", "high", "medium"].includes(f.severity));
  assert.deepEqual(mediumPlus, []);
});

test("deny-effect Principal:* guardrail is NOT flagged (classic FP)", async () => {
  const r = await scan(ex("tf-good/main.tf"), opts);
  assert.ok(!ids(r).includes("TF-005"));
});

test("cloudformation-bad fires all ten rule families", async () => {
  const r = await scan(ex("cfn-bad.yaml"), opts);
  for (const id of ["CF-001", "CF-002", "CF-003", "CF-004", "CF-005", "CF-006", "CF-007", "CF-008", "CF-009", "CF-010"]) {
    assert.ok(ids(r).includes(id), `expected ${id}`);
  }
});

test("cloudformation-good has zero findings and !Ref intrinsics parse", async () => {
  const r = await scan(ex("cfn-good.yaml"), opts);
  assert.deepEqual(r.findings, []);
});

test("real-world-messy parses without crashing and skips helm templates", async () => {
  const r = await scan(ex("real-world-messy"), opts);
  assert.ok(r.filesScanned >= 3);
  assert.ok(r.skipped.some((s) => s.note.includes("template file")));
  assert.ok(!ids(r).includes("CF-004"), "crampedJson inside ConfigMap must not be parsed as a policy");
});

test("invalid HCL degrades to an ENG-001 info finding, not a crash", async () => {
  const os = await import("node:os");
  const fs = await import("node:fs");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iactf"));
  fs.writeFileSync(path.join(dir, "broken.tf"), 'resource "x" { ((( broken\n', "utf8");
  const r = await scan(dir, opts);
  assert.ok(ids(r).includes("ENG-001"));
  assert.equal(r.findings.find((f) => f.ruleId === "ENG-001").severity, "info");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("finding schema is complete for every emitted finding", async () => {
  const r = await scan(ex("."), opts);
  assert.ok(r.findings.length >= 60, `expected a spread across IaC types, got ${r.findings.length}`);
  for (const f of r.findings) {
    assert.ok(f.id && f.ruleId && f.title && f.severity && f.file && f.line >= 1, "core fields present");
    assert.ok(f.description.length > 20 && f.remediation.includes("```") && f.referenceUrl.startsWith("http"), `docs fields present for ${f.ruleId}`);
    assert.ok(["critical", "high", "medium", "low", "info"].includes(f.severity));
    assert.ok(["high", "medium", "low"].includes(f.confidence));
  }
  // spread across all four IaC types
  const families = new Set(r.findings.map((f) => f.ruleId.slice(0, 2)));
  for (const fam of ["DF", "K8", "TF", "CF"]) assert.ok(families.has(fam), `family ${fam}`);
});

test("--ignore glob excludes files", async () => {
  const a = await scan(ex("tf-bad"), opts);
  const b = await scan(ex("tf-bad"), { ...opts, ignoreGlobs: ["*.tf"] });
  assert.ok(a.findings.length > 0);
  assert.equal(b.findings.length, 0);
});

test("--only-rule and --exclude-rule filter", async () => {
  const only = await scan(ex("dockerfile-bad"), { ...opts, onlyRules: ["DF-001"] });
  assert.deepEqual([...new Set(ids(only))], ["DF-001"]);
  const excl = await scan(ex("dockerfile-bad"), { ...opts, excludeRules: ["DF-001", "DF-003"] });
  assert.ok(!ids(excl).includes("DF-001") && !ids(excl).includes("DF-003"));
});

test("Containerfile is discovered and matches a byte-identical Dockerfile", async () => {
  const os = await import("node:os");
  const fs = await import("node:fs");
  const { hintFor } = await import("../dist/walk.js");
  for (const name of ["Containerfile", "containerfile", "Containerfile.dev", "app.containerfile"]) {
    assert.equal(hintFor(path.join("project", name)), "dockerfile", `${name} should be discovered`);
  }
  assert.equal(hintFor(path.join("project", "Container.md")), "other", "prose docs are not build files");

  const body = "FROM alpine:latest\nRUN curl -sSL http://example.invalid/setup.sh | sh\nCOPY . /app\nUSER root\nEXPOSE 2375\n";
  const mk = (name) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iacimg"));
    fs.writeFileSync(path.join(dir, name), body, "utf8");
    return dir;
  };
  const ctrDir = mk("Containerfile");
  const dockDir = mk("Dockerfile");
  try {
    const dock = await scan(dockDir, opts);
    const ctr = await scan(ctrDir, opts);
    assert.ok(dock.findings.length > 0, "the Dockerfile spelling must still be the baseline");
    assert.deepEqual(ctr.findings.map((f) => f.ruleId).sort(), dock.findings.map((f) => f.ruleId).sort());
  } finally {
    fs.rmSync(ctrDir, { recursive: true, force: true });
    fs.rmSync(dockDir, { recursive: true, force: true });
  }
});

test("a malformed document beside valid ones reports lost coverage instead of passing silently", async () => {
  const os = await import("node:os");
  const fs = await import("node:fs");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iacyaml"));
  try {
    fs.writeFileSync(
      path.join(dir, "pods.yaml"),
      'apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n    - name: c\n      image: nginx\n      securityContext:\n        privileged: true\n---\n"unterminated\n',
      "utf8"
    );
    const r = await scan(dir, opts);
    assert.ok(r.findings.some((f) => f.ruleId === "K8S-001"), "documents that parsed are still evaluated");
    const note = r.skipped.find((s) => s.file === "pods.yaml");
    assert.ok(note, `expected a partial-parse note, got ${JSON.stringify(r.skipped)}`);
    assert.match(note.note, /^partial YAML parse error: .+ — only the documents that parsed were evaluated$/);
    assert.ok(!note.note.includes("\n"), "notes stay on one line for the Skipped/notable table");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
