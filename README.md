# iac-guard

Offline infrastructure-as-code security checks for **Terraform, Kubernetes,
Dockerfiles/Containerfiles, and CloudFormation** — one binary, no network, no other scanners
shelled out. 71 rules with parsed-position output (file:line:col from real
AST node ranges, not regex guesswork), SARIF 2.1.0, plan-file mode, PR diff
gating, inline suppressions, and baselines.

```bash
npm install -g iac-guard   # or: npx iac-guard examples/tf-bad
```

Requires Node ≥ 20. Fully offline: no telemetry, no rule downloads.

## Quick start

```bash
iac-guard .                     # scan a repo (autodetects file types)
iac-guard --fail-on high .      # gate CI only on high/critical
iac-guard --format sarif . > results.sarif
iac-guard --plan plan.json      # evaluate `terraform show -json` output
iac-guard diff main.json pr.json --fail-on high   # PR gating: NEW findings only
iac-guard rules                 # list every rule
```

Exit codes: **0** clean · **1** findings at/above `--fail-on` (default
`medium`) · **2** usage/internal error.

## Verified output

`node dist/cli.js --no-color examples/tf-bad/s3.tf` (real, trimmed):

```text
s3.tf
  aws_s3_bucket.logs
    MEDIUM   TF-002   2:1     S3 bucket without server-side encryption
      │ resource "aws_s3_bucket" "logs" {
    MEDIUM   TF-004   2       S3 bucket missing public access block
      │ resource "aws_s3_bucket" "logs" {
    HIGH     TF-001   4:12    S3 bucket with public ACL
      │ acl    = "public-read"
  aws_s3_bucket_policy.public
    CRITICAL TF-005   14:9    Bucket policy grants wildcard principal
      │ Principal = "*"
    HIGH     TF-022   15:9    Bucket policy grants wildcard Action
      │ Action    = "*"
  aws_iam_policy.admin_shortcut
    HIGH     TF-010   28:31   IAM policy uses Action "*"
      │ { "Effect": "Allow", "Action": "*", "Resource": "*" }
```

`iac-guard examples/k8s-bad.yaml` reports, among 38 findings (trimmed):

```text
  Deployment/web volume docker-sock
    CRITICAL K8S-010  22:19   hostPath mount of escape-critical node path
      │ path: /var/run/docker.sock
  Deployment/web env DB_PASSWORD
    CRITICAL K8S-017  43:22   Literal secret in environment variable
      │ value: literal-not-a-real-secret-value
  ClusterRoleBinding/admin-binding
    CRITICAL K8S-020  117:9   Binding to cluster-admin
      │ name: cluster-admin
```

All `*-good` fixtures scan to **zero medium+ findings** (exit 0); the
`examples/real-world-messy/` fixtures (YAML anchors/aliases, comments inside
flow mappings, tab-in-flow Dockerfile continuations, heredoc IAM JSON) parse
without errors, and Helm templates are **noted as skipped**, not misparsed.

## Rules

Full generated reference: **[docs/RULES.md](docs/RULES.md)**
(`npm run docs:rules` regenerates it from the registry; CI fails on drift).

| Family | Count | Highlights |
| --- | --- | --- |
| Dockerfile / Containerfile (DF-) | 13 | `:latest`/missing/unpinned base, root USER, ADD URL, secret ENV/ARG, curl\|sh, chmod 777, EXPOSE 22/2375/3389/6379, COPY .ssh/.env/keys, cache/pin hygiene, HEALTHCHECK — autodetected from `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile`, `Containerfile.*`, `*.containerfile` |
| Kubernetes (K8S-) | 26 | privileged, escalation, UID 0, host namespaces, dangerous caps, hostPath escapes (docker.sock → critical), seccomp Unconfined, limits, latest images, literal env secrets, stringData, cluster-admin & wildcard RBAC, exposed Services, Ingress TLS, directory-level NetworkPolicy heuristic |
| Terraform (TF-) | 22 | S3 ACL/encryption/versioning/PAB/wildcard policy, open SG ingress (critical on 22/3389/full range), RDS public/unencrypted, IAM `Action:"*"`/`Resource:"*"` — literal JSON **and** `jsonencode()` forms, password policy, secret-shaped var defaults, GCS allUsers, GCP firewall 0.0.0.0/0, AKS exposure, local-exec, provider/module pins |
| CloudFormation (CF-) | 10 | SG `0.0.0.0/0` and `::/0`, admin ports open, IAM wildcards, IAM User AccessKey, S3 PublicAccessBlock, RDS public/unencrypted, DeletionPolicy |

False-positive posture: `Effect: Deny` + `Principal: "*"` (the AWS-recommended
bucket guardrail) is deliberately **not** flagged; anchors/aliases are resolved
before evaluation; interpolation references (`${…}`, `{{…}}`) are treated as
non-literals.

## Suppression

Inline, two semantics — the distinction matters:

```yaml
# iac-guard:ignore K8S-005 CNI plugin needs host network   ← own-line: applies to the NEXT line
spec:
  hostNetwork: true

resource "aws_s3_bucket" "b" { acl = "private" }           # iac-guard:ignore TF-002 intentional  ← trailing: its OWN line
```

Dockerfile:

```dockerfile
# iac-guard:ignore DF-012 healthcheck handled by orchestrator   ← NEXT line
FROM alpine:3.19@sha256:aaaa…
```

Baseline for gradual rollout — accept today's findings, gate only on new ones:

```bash
iac-guard --write-baseline .iac-guard-baseline.json .
iac-guard --baseline .iac-guard-baseline.json .   # exit 0 unless NEW findings appear
```

## Configuration (`--config iac-guard.json`)

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `failOn` | severity | `"medium"` | exit-1 threshold |
| `format` | table\|json\|sarif | `table` | output format |
| `onlyRules` / `excludeRules` | string[] | — | rule allow/deny list |
| `ignore` | glob[] | — | repo-relative paths to skip (`dist/**`, `vendor/*.tf`…) |
| `baseline` | path | — | suppression baseline to read |
| `quiet` | bool | false | hide skip notes in table output |
| `color` | bool | auto | ANSI colors |

CLI flags override config values. `NO_COLOR` is honoured.

## Plan mode (`--plan`)

`iac-guard --plan plan.json` evaluates `terraform show -json` output, so
findings reflect **resolved values** (module variables, defaults, data-source
results) instead of raw HCL syntax. Positions then point into the plan JSON.
Rules marked *Plan mode: yes* in docs/RULES.md work there — all value-based
resource rules (S3, SG ingress, RDS, IAM wildcards, GCS/GCP, AKS); the
source-only rules are the ones that need HCL context: TF-013 (variable
defaults), TF-018 (provisioners), TF-019/TF-020 (provider/module pins).

## CI snippet

```yaml
- run: npx iac-guard@0.1.0 --fail-on high --format sarif . > iac-guard.sarif
```

PR gating with only-new-findings semantics:

```bash
iac-guard --json --fail-on high . > pr.json
iac-guard --json --fail-on high base/ > main.json
iac-guard diff main.json pr.json --fail-on high   # fails only on NEW high+
```

## Development

```bash
npm install && npm test        # 46 tests, fully offline (incl. per-rule firing coverage)
npm run docs:rules             # regenerate docs/RULES.md from the registry
node dist/cli.js examples      # demo run against the bundled fixtures
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule (fixtures +
tests + doc regeneration are mandatory).

### Runtime dependencies (2, both justified)

| Dep | Why |
| --- | --- |
| `yaml` | battle-tested YAML 1.2 parser with node **ranges** — required for correct line/column on real-world (multi-document, anchor-heavy) manifests; hand-rolling a YAML parser would maximize false positives |
| `@cdktf/hcl2json` | HashiCorp-maintained HCL2→JSON parser; correct block semantics (nested blocks vs attributes, heredocs) instead of regex HCL. On unparseable HCL it degrades to a single `ENG-001` info finding, never a crash |

## Non-goals

Being honest about what static IaC scanning cannot do:

- **Not a planner.** iac-guard cannot resolve module variables, remote data
  sources, provider-computed values, or `count`/`for_each` at runtime.
  Value-based rules are therefore **heuristics on syntax** (e.g. TF-004 joins
  public-access-block resources by name substring; K8S-024 flags Ingresses
  without `spec.tls` even if TLS terminates at a cloud LB). `--plan` mode
  removes much of this blindness — prefer it where a plan exists.
- **Not a policy-as-a-service** — no org policy language, no approval flows.
- **Not a drift detector** — it reads what you wrote, not what is deployed.
- **Not a cloud-account posture scanner** — no AWS/GCP/Azure API calls (by
  design: it works offline and cannot leak credentials).
- **Passing means "no detected patterns", not "compliant."** 0 findings is a
  floor, not a ceiling; treat findings with the `confidence` field attached.

## How it compares

| Tool | Scope | Strength | Why iac-guard anyway |
| --- | --- | --- | --- |
| [checkov](https://github.com/bridgecrewio/checkov) | very broad IaC + plan | huge rule set, community-backed | heavier Python runtime; iac-guard is a single zero-network Node CLI with diff gating and baselines built in — fewer moving parts for a pre-commit/CI slot. |
| [tfsec](https://github.com/aquasecurity/trivy) (now Trivy) | Terraform-focused | mature TF checks, rich integrations | Trivy is a large multi-scanner platform; if you only want IaC lint of four formats with tight line resolution, this is ~2 deps. |
| [kube-linter](https://github.com/stackrox/kube-linter) | Kubernetes only | strong pod-security defaults | no Dockerfile/Terraform/CFN coverage, no cross-file directory checks like K8S-026. |
| [hadolint](https://github.com/hadolint/hadolint) | Dockerfile only | the reference Dockerfile linter | excellent at style+hygiene; does not do security-aware cross-IaC output (SARIF, diff, baseline) that a mixed repo needs. |

Use the best tool per file if you already have one — iac-guard aims to be the
cheap, consistent default for repos mixing four IaC languages, not to replace
deep specialists. Its rule set is smaller than checkov's or Trivy's by design.

## License

MIT — see [LICENSE](LICENSE).
