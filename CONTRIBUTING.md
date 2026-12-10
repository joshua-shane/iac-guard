# Contributing

Thanks for helping. Everything below is also what CI enforces.

## Setup

```bash
npm install
npm run build
npm test        # builds first, then runs node --test on tests/*.test.js (fully offline)
```

## How to add a rule

1. **Pick the family**: `DF-` Dockerfile, `K8S-` Kubernetes, `TF-` Terraform,
   `CF-` CloudFormation. Use the next free number in that family.
2. **Write the rule** in the matching file under `src/rules/` using the small
   factory already in the file: id, title, severity, confidence, description
   (why it matters), remediation (must contain a corrected code block),
   referenceUrl, and a `check(ctx)` that calls `ctx.report()`.
   - Kubernetes/CloudFormation: walk `ctx.yaml.docs` and resolve positions with
     `posOf(ctx, docIndex, yamlPath)` — never guess line numbers.
   - Terraform: iterate `ctx.tf.blocks` (same shape in source and `--plan` mode)
     and use `findInBlock(ctx, block, needle)` to stay inside the block's lines.
3. **Set `kinds`** — add `"plan"` and `planMode: true` only if the rule is
   meaningful against resolved `terraform show -json` values.
4. **Add fixtures in `examples/`**: every rule needs a VIOLATING case (add to
   `*-bad` fixtures) and a COMPLIANT case (make sure `*-good` fixtures still
   produce zero medium+ findings). Credibility depends on false-positive
   behaviour, so also think about the messy cases in `examples/real-world-messy/`.
5. **Add a test** in `tests/engine.test.js` asserting the rule fires on the bad
   fixture (and, for false-positive-prone rules, does not fire on the good one).
6. **Regenerate docs** (they are generated from the registry, never hand-edited):

```bash
npm run docs:rules
```

CI fails if `docs/RULES.md` is stale.

## Conventions

- Do not shell out to other scanners — detection lives here.
- Keep engine patterns honest: never commit credential-format literals into
  fixtures; use `REPLACE_ME_NOT_A_REAL_TOKEN`-style placeholders.
- Suppression directives distinguish own-line (applies to the NEXT line) from
  trailing (applies to its OWN line) — preserve that distinction.
- Exit codes: 0 clean, 1 findings at/above `--fail-on`, 2 usage/internal error.
