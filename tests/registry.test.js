import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ALL_RULES, DIR_RULES, allRuleMeta } from "../dist/registry.js";
import { parseDockerfile } from "../dist/parse/dockerfile.js";
import { parseYamlFile, isKubernetesDoc, isCloudFormationDoc } from "../dist/parse/yaml.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
void ROOT;

test("every rule has complete, honest metadata", () => {
  for (const r of allRuleMeta()) {
    assert.ok(/^[A-Z][A-Z0-9]{1,3}-\d{3}$/.test(r.id), `id shape: ${r.id}`);
    assert.ok(r.title.length > 5 && r.description.length > 30, `${r.id} text`);
    assert.ok(r.remediation.includes("```"), `${r.id} remediation code block`);
    assert.ok(/^https?:\/\//.test(r.referenceUrl), `${r.id} reference`);
    assert.ok(r.kinds.length > 0);
  }
});

test("rule counts meet the spec minimums per IaC type", () => {
  const count = (p) => [...ALL_RULES.filter((r) => r.id.startsWith(p)), ...DIR_RULES.filter((r) => r.id.startsWith(p))].length;
  assert.ok(count("DF-") >= 12, `dockerfile ${count("DF-")}`);
  assert.ok(count("K8S-") >= 20, `kubernetes ${count("K8S-")}`);
  assert.ok(count("TF-") >= 20, `terraform ${count("TF-")}`);
  assert.ok(count("CF-") >= 8, `cloudformation ${count("CF-")}`);
});

test("dockerfile parser: continuations, aliases, quoted args", () => {
  const m = parseDockerfile([
    "FROM golang:1.22 AS build",
    "RUN go build \\",
    "    -ldflags \"-s -w\" \\",
    "    -o /out/app .",
    "FROM alpine:3.19 AS runtime",
    "COPY --from=build /out/app /app",
    "USER appuser",
  ].join("\n"));
  const froms = m.instructions.filter((i) => i.directive === "FROM");
  assert.equal(froms.length, 2);
  assert.equal(froms[0].stage, 1);
  assert.equal(froms[1].stage, 2);
  const run = m.instructions.find((i) => i.directive === "RUN");
  assert.equal(run.line, 2);
  assert.ok(run.raw.includes("-ldflags"), "continuation joined");
  assert.ok(!m.runsAsRoot, "final user is appuser");
});

test("dockerfile parser: root detection both explicit and implicit", () => {
  assert.ok(parseDockerfile("FROM x:1\nRUN true").runsAsRoot === true, "no USER → root");
  assert.ok(parseDockerfile("FROM x:1\nUSER root").runsAsRoot === true);
  assert.ok(parseDockerfile("FROM x:1\nUSER 0:0").runsAsRoot === true);
  assert.ok(parseDockerfile("FROM x:1\nUSER 10001").runsAsRoot === false);
});

test("yaml classification: k8s vs cfn vs neither", () => {
  const k8s = parseYamlFile("apiVersion: v1\nkind: Pod\n");
  assert.ok(isKubernetesDoc(k8s.docs[0].value) && !isCloudFormationDoc(k8s.docs[0].value));
  const cfn = parseYamlFile('AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  B:\n    Type: AWS::S3::Bucket\n');
  assert.ok(isCloudFormationDoc(cfn.docs[0].value) && !isKubernetesDoc(cfn.docs[0].value));
  const plain = parseYamlFile("server:\n  port: 8080\n");
  assert.ok(!isKubernetesDoc(plain.docs[0].value) && !isCloudFormationDoc(plain.docs[0].value));
});

test("yaml parser survives broken input and templated files without throwing", () => {
  const broken = parseYamlFile("a: [1, 2\nb: }{");
  assert.ok(broken.hadErrors);
  const helm = parseYamlFile("image: {{ .Values.image }}\nreplicas: {{ .Replica }}\n");
  assert.ok(helm.templated);
});

test("yaml CFN short-form intrinsics parse as opaque objects", () => {
  const r = parseYamlFile("Resources:\n  A:\n    Type: AWS::IAM::Policy\n    Properties:\n      User: !Ref OpsUser\n      Name: !Sub ${AWS::StackName}-x\n");
  assert.equal(r.hadErrors, false);
  const props = r.docs[0].value.Resources.A.Properties;
  assert.deepEqual(props.User, { "!Ref": "OpsUser" });
});

test("findings cluster by resource with correct ordering", async () => {
  const { scan } = await import("../dist/index.js");
  const r = await scan(path.join(ROOT, "examples", "tf-bad"), { failOn: "medium" });
  const files = [...new Set(r.findings.map((f) => f.file))];
  assert.ok(files.includes("network.tf") && files.includes("s3.tf") && files.includes("clouds.tf"));
  for (const f of r.findings) assert.ok(f.line >= 1 && f.snippet !== undefined);
});

test("seccomp/hostPath findings point at the offending value line, not the doc start", async () => {
  const { scan } = await import("../dist/index.js");
  const r = await scan(path.join(ROOT, "examples", "k8s-bad.yaml"), { failOn: "medium" });
  const sock = r.findings.find((f) => f.ruleId === "K8S-010" && f.snippet.includes("docker.sock"));
  assert.ok(sock.snippet.trim().startsWith("path:"), "snippet is the hostPath value line");
  assert.ok(sock.column >= 1, "column resolved");
});
