# Changelog

All notable changes to this project are documented here.
The format follows Keep a Changelog; this project uses SemVer.

## 0.1.0

Initial release.

- Autodetection of Dockerfiles, Terraform (`*.tf`), Kubernetes YAML, and
  CloudFormation YAML/JSON, with explicit skip notes for Helm-style templates.
- 71 rules: 13 Dockerfile, 26 Kubernetes (incl. a directory-level
  NetworkPolicy heuristic), 22 Terraform, 10 CloudFormation.
- Parsed-position resolution: YAML node offsets (multi-document correct),
  Dockerfile instruction lines, Terraform block brace ranges.
- `--plan` mode evaluating `terraform show -json` output for plan-capable rules.
- `diff` command for PR gating against two saved `--json` scans.
- Output formats: table, `--json`, SARIF 2.1.0 (`--format sarif`).
- Suppression: own-line vs trailing `# iac-guard:ignore RULE_ID [reason]`
  directives, plus baseline files (`--write-baseline` / `--baseline`).
- `--config`, `--ignore`, `--only-rule`, `--exclude-rule`, `--fail-on`,
  `--quiet`, `--no-color`, `--help`, `--version`.
- Graceful degradation: unparseable HCL yields an `ENG-001` info finding
  instead of crashing the scan.
- Generated rule documentation (`npm run docs:rules`) enforced in CI.
