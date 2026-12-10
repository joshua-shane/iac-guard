import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scan } from "../dist/index.js";
import { ALL_RULES, DIR_RULES } from "../dist/registry.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ex = (p) => path.join(ROOT, "examples", p);

const BAD_TARGETS = [
  "dockerfile-bad",
  "k8s-bad.yaml",
  "tf-bad",
  "cfn-bad.yaml",
  "real-world-messy",
];

test("every registered rule fires against at least one bad fixture", async () => {
  const fired = new Map();
  for (const target of BAD_TARGETS) {
    const r = await scan(ex(target), { failOn: "info" });
    for (const f of r.findings) if (!fired.has(f.ruleId)) fired.set(f.ruleId, target);
  }
  const all = [...ALL_RULES, ...DIR_RULES].map((rule) => rule.id);
  const missing = all.filter((id) => !fired.has(id));
  // A rule that can never fire is either dead code or a missing fixture —
  // secretguard shipped exactly this bug, so the build must not go green on it.
  assert.deepEqual(missing, [], `rules that never fired: ${missing.join(", ")}`);
  assert.ok(all.length >= 60, `registry should hold the spec minimum of rules, got ${all.length}`);
});

test("bad fixtures produce a spread across all four IaC families", async () => {
  const perTarget = {
    "dockerfile-bad": "DF",
    "k8s-bad.yaml": "K8S",
    "tf-bad": "TF",
    "cfn-bad.yaml": "CF",
  };
  for (const [target, family] of Object.entries(perTarget)) {
    const r = await scan(ex(target), { failOn: "info" });
    const hits = r.findings.filter((f) => f.ruleId.startsWith(family));
    assert.ok(hits.length >= 5, `${target} should trip many ${family} rules, got ${hits.length}`);
  }
});

test("good fixtures are clean at every severity threshold", async () => {
  for (const good of ["dockerfile-good", "k8s-good.yaml", "tf-good", "cfn-good.yaml"]) {
    const r = await scan(ex(good), { failOn: "info" });
    assert.deepEqual(
      r.findings.map((f) => `${f.ruleId}@${f.file}:${f.line}`),
      [],
      `${good} must produce zero findings even at --fail-on info`,
    );
  }
});
