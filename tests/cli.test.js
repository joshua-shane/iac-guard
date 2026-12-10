import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "dist", "cli.js");
const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: ROOT, env: { ...process.env, NO_COLOR: "1" } });

test("--help prints usage and exits 0", () => {
  const r = run("--help");
  assert.equal(r.status, 0);
  assert.match(r.stdout, /USAGE/);
  assert.match(r.stdout, /Exit codes: 0 clean/);
});

test("--version prints semver and exits 0", () => {
  const r = run("--version");
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^iac-guard \d+\.\d+\.\d+/);
});

test("unknown flag exits 2 with usage", () => {
  const r = run("--bogus-flag");
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown flag --bogus-flag/);
});

test("missing path exits 2", () => {
  assert.equal(run("does-not-exist-xyz").status, 2);
});

test("bad --format exits 2", () => {
  assert.equal(run("--format", "xml", "examples").status, 2);
});

test("scan of bad fixture exits 1, good exits 0", () => {
  assert.equal(run("--no-color", "examples/dockerfile-bad").status, 1);
  assert.equal(run("--no-color", "examples/dockerfile-good").status, 0);
});

test("--fail-on high downgrades a low-only scan to exit 0", () => {
  const r = run("--no-color", "--fail-on", "high", "--only-rule", "DF-012", "examples/dockerfile-bad");
  assert.equal(r.status, 0);
});

test("--json output parses with findings and summary", () => {
  const r = run("--json", "examples/k8s-bad.yaml");
  assert.equal(r.status, 1);
  const data = JSON.parse(r.stdout);
  assert.ok(Array.isArray(data.findings) && data.findings.length > 10);
  assert.equal(data.tool, "iac-guard");
  assert.ok(data.summary.critical >= 3);
});

test("--format sarif emits SARIF 2.1.0", () => {
  const r = run("--format", "sarif", "examples/cfn-bad.yaml");
  const sarif = JSON.parse(r.stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "iac-guard");
  assert.ok(sarif.runs[0].results.length > 5);
  const ruleIds = new Set(sarif.runs[0].tool.driver.rules.map((x) => x.id));
  assert.ok(ruleIds.has("CF-006"));
});

test("rules command lists all four families; --json variant parses", () => {
  const r = run("rules");
  assert.equal(r.status, 0);
  for (const id of ["DF-001", "K8S-010", "TF-007", "CF-006", "K8S-026"]) assert.match(r.stdout, new RegExp(id));
  const j = JSON.parse(run("rules", "--json").stdout);
  assert.ok(j.length >= 68, `expected >=68 rules, got ${j.length}`);
});

test("--config file applies onlyRules and failOn", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iaccfg"));
  const cfg = path.join(dir, "iac-guard.json");
  fs.writeFileSync(cfg, JSON.stringify({ failOn: "critical", onlyRules: ["DF-004", "DF-012"] }), "utf8");
  const r = run("--no-color", "--config", cfg, "examples/dockerfile-bad");
  // DF-004 is high (< critical) → exit 0 but still listed; DF-001 must be gone
  assert.equal(r.status, 0);
  assert.match(r.stdout, /DF-004/);
  assert.match(r.stdout, /DF-012/);
  assert.doesNotMatch(r.stdout, /DF-001/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("--plan mode evaluates plan-capable rules", () => {
  const r = run("--no-color", "--plan", "examples/plan-sample.json");
  assert.equal(r.status, 1);
  assert.match(r.stdout, /TF-007/);
  assert.match(r.stdout, /TF-001/);
});

test("diff command gates a PR on new findings", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iacdiff"));
  const w1 = path.join(dir, "before.json");
  const w2 = path.join(dir, "after.json");
  fs.writeFileSync(w1, run("--json", "examples/dockerfile-good").stdout);
  fs.writeFileSync(w2, run("--json", "examples/dockerfile-bad").stdout);
  const d = run("diff", w1, w2);
  assert.equal(d.status, 1);
  assert.match(d.stdout, /NEW findings: \d+/);
  assert.match(d.stdout, /FAIL: new/);
  const same = run("diff", w2, w2);
  assert.equal(same.status, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});
