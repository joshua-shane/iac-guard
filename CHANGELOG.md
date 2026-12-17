# Changelog

All notable changes to this project are documented here.
The format follows Keep a Changelog; this project uses SemVer.

## Unreleased

### Fixed

- **Containerfiles are now scanned.** Discovery tested
  `path.extname(...) === "containerfile"`, which can never hold because
  `extname` keeps its leading dot, so `Containerfile` — the Podman/buildah
  spelling of the same format — fell through to the ignored `other` hint. Repos
  built from a Containerfile passed the gate with zero Dockerfile findings.
  `Containerfile`, `Containerfile.*` and `*.containerfile` now match the same
  rules as their Dockerfile equivalents.
- **Partial YAML parse failures are reported instead of passing silently.** When
  one document of a multi-document file was malformed, the valid documents were
  still evaluated but nothing was recorded, so a green run quietly covered less
  than it claimed. These files now emit a `partial YAML parse error` note in
  `skipped` (`--json`, SARIF and the table footer) next to the findings from the
  documents that did parse.
- YAML parse-error notes are flattened to a single line so the `Skipped/notable:`
  block stays one row per file.
- `DF-012` reports the scanned file's own name rather than a hardcoded
  "Dockerfile" label.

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
