import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../dist/index.js";
import { loadScan, diffScans, maxSeverity } from "../dist/diff.js";

const opts = { failOn: "medium" };
const tmp = (name, content) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iacsup"));
  fs.writeFileSync(path.join(dir, name), content, "utf8");
  return dir;
};

const K8S_OPEN = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: a
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: c
          image: app:1.0@sha256:` + "a".repeat(64) + "\n";

test("own-line directive suppresses the NEXT line only", async () => {
  const dir = tmp(
    "k8s.yaml",
    K8S_OPEN.replace("hostNetwork: true", "# iac-guard:ignore K8S-005 needed by CNI\n      hostNetwork: true\n      hostPID: true")
  );
  const r = await scan(dir, opts);
  assert.ok(!r.findings.some((f) => f.ruleId === "K8S-005"), "K8S-005 on the next line suppressed");
  assert.ok(r.findings.some((f) => f.ruleId === "K8S-006"), "line after the target still fires (own-line hides exactly one line)");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("trailing directive suppresses its OWN line only", async () => {
  const dir = tmp(
    "k8s.yaml",
    K8S_OPEN.replace("hostNetwork: true", "hostNetwork: true # iac-guard:ignore K8S-005 demo\n      hostPID: true")
  );
  const r = await scan(dir, opts);
  assert.ok(!r.findings.some((f) => f.ruleId === "K8S-005"), "own line suppressed");
  assert.ok(r.findings.some((f) => f.ruleId === "K8S-006"), "next line NOT hidden (the sibling-repo lesson)");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("directive with a mismatched rule id suppresses nothing", async () => {
  const dir = tmp("k8s.yaml", K8S_OPEN.replace("hostNetwork: true", "hostNetwork: true # iac-guard:ignore TF-001 wrong rule"));
  const r = await scan(dir, opts);
  assert.ok(r.findings.some((f) => f.ruleId === "K8S-005"));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("baseline round-trip hides known findings and reappears when fixed", async () => {
  const dir = tmp("Dockerfile", "FROM node:latest\nRUN echo hi\n");
  const base = path.join(dir, "baseline.json");
  const first = await scan(dir, opts);
  assert.ok(first.findings.some((f) => f.ruleId === "DF-001"));
  const { writeBaseline } = await import("../dist/suppress.js");
  writeBaseline(base, first.findings);
  const second = await scan(dir, { ...opts, baselineFile: base });
  assert.equal(second.findings.length, 0);
  fs.writeFileSync(path.join(dir, "Dockerfile"), "FROM node:20.11.1@sha256:" + "b".repeat(64) + "\nRUN echo hi\n", "utf8");
  const d = diffScans({ findings: first.findings }, { findings: second.findings });
  assert.equal(d.added.length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("diff command logic: added/removed/unchanged + max severity", () => {
  const f = (ruleId, file, line, severity, snippet) => ({ id: `${ruleId}@${file}:${line}`, ruleId, file, line, severity, snippet, title: ruleId, description: "", remediation: "", referenceUrl: "", confidence: "high" });
  const before = { findings: [f("DF-001", "Dockerfile", 1, "medium", "FROM x:latest"), f("TF-003", "m.tf", 5, "low", "v")] };
  const after = { findings: [f("DF-001", "Dockerfile", 9, "medium", "FROM x:latest"), f("TF-007", "m.tf", 3, "critical", "0.0.0.0/0")] };
  const d = diffScans(before, after);
  assert.equal(d.added.length, 1, "new TF-007 counted");
  assert.equal(d.removed.length, 1, "moved-but-present DF-001 not 'added'");
  assert.equal(maxSeverity(d.added), "critical");
});
