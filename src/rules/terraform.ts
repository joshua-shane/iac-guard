import type { Rule, RuleContext, TfBlock } from "../types.js";
import {
  bodies,
  blockName,
  findInBlock,
  isAdminPort,
  isWildcard,
  isOpenCidr,
  isIpv6Open,
  scanPolicy,
  scalar,
  str,
  strList,
  toNum,
} from "./common.js";
import { isSecretLiteral, keyLooksSecret } from "../util.js";
import { isPlainObject } from "../parse/yaml.js";

const KINDS_TF_ONLY: Rule["kinds"] = ["terraform"];
const KINDS_BOTH: Rule["kinds"] = ["terraform", "plan"];

function resources(ctx: RuleContext, ...types: string[]): TfBlock[] {
  return (ctx.tf?.blocks ?? []).filter(
    (b) => b.blockType === "resource" && types.some((t) => b.labels[0] === t || b.labels[0]?.endsWith("." + t))
  );
}

function tfFind(ctx: RuleContext, b: TfBlock, needle: string): { line: number; column?: number } {
  return findInBlock(ctx, b, needle);
}

const R = (
  id: string,
  title: string,
  severity: Rule["severity"],
  confidence: Rule["confidence"],
  planMode: boolean,
  description: string,
  remediation: string,
  referenceUrl: string,
  check: (ctx: RuleContext) => void
): Rule => ({
  id,
  title,
  severity,
  confidence,
  planMode,
  description,
  remediation,
  referenceUrl,
  kinds: planMode ? KINDS_BOTH : KINDS_TF_ONLY,
  check,
});

export const terraformRules: Rule[] = [
  R(
    "TF-001",
    "S3 bucket with public ACL",
    "high",
    "high",
    true,
    "acl = public-read/public-read-write makes object contents world-readable (or writable) regardless of bucket policy intent.",
    "Use private ACL and grant access via policies:\n\n```hcl\nresource \"aws_s3_bucket\" \"data\" {\n  acl = \"private\"\n}\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_s3_bucket")) {
        const acl = str(b.body.acl);
        if (["public-read", "public-read-write", "authenticated-read"].includes(acl)) {
          const p = tfFind(ctx, b, `"${acl}"`);
          ctx.report({ ruleId: "TF-001", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-002",
    "S3 bucket without server-side encryption",
    "medium",
    "high",
    true,
    "No server_side_encryption_configuration block (and no separate aws_s3_bucket_server_side_encryption_configuration resource): objects rest unencrypted at rest beyond AWS defaults, failing compliance baselines.",
    "```hcl\nresource \"aws_s3_bucket_server_side_encryption_configuration\" \"b\" {\n  bucket = aws_s3_bucket.data.id\n  rule {\n    apply_server_side_encryption_by_default { sse_algorithm = \"aws:kms\" }\n  }\n}\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingEncryption.html",
    (ctx) => {
      const encBlocks = resources(ctx, "aws_s3_bucket_server_side_encryption_configuration").map((b) => str(b.body.bucket));
      for (const b of resources(ctx, "aws_s3_bucket")) {
        const hasNested = bodies(b.body, "server_side_encryption_configuration").length > 0;
        const covered = encBlocks.some((ref) => ref.includes(`aws_s3_bucket.${b.labels[1]}.`));
        if (!hasNested && !covered) {
          const p = tfFind(ctx, b, `resource "aws_s3_bucket"`);
          ctx.report({ ruleId: "TF-002", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-003",
    "S3 bucket without versioning",
    "low",
    "high",
    true,
    "Without versioning an accidental or malicious delete/overwrite destroys data; versioning is also required for several recovery and replication patterns.",
    "```hcl\nresource \"aws_s3_bucket_versioning\" \"b\" {\n  bucket = aws_s3_bucket.data.id\n  versioning_configuration { status = \"Enabled\" }\n}\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html",
    (ctx) => {
      const ver = resources(ctx, "aws_s3_bucket_versioning").map((b) => str(b.body.bucket));
      for (const b of resources(ctx, "aws_s3_bucket")) {
        const hasNested = bodies(b.body, "versioning").length > 0;
        const covered = ver.some((ref) => ref.includes(`aws_s3_bucket.${b.labels[1]}.`));
        if (!hasNested && !covered) {
          ctx.report({ ruleId: "TF-003", line: b.line || 1, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-004",
    "S3 bucket missing public access block",
    "medium",
    "medium",
    true,
    "No aws_s3_bucket_public_access_block (or bucket-level block_public_acls) for this bucket: anything that later grants a public ACL/policy becomes instantly world-readable.",
    "```hcl\nresource \"aws_s3_bucket_public_access_block\" \"b\" {\n  bucket                  = aws_s3_bucket.data.id\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    (ctx) => {
      const pab = resources(ctx, "aws_s3_bucket_public_access_block").map((b) => str(b.body.bucket));
      for (const b of resources(ctx, "aws_s3_bucket")) {
        const covered = pab.some((ref) => ref.includes(`aws_s3_bucket.${b.labels[1]}.`));
        if (covered) continue;
        ctx.report({ ruleId: "TF-004", line: b.line || 1, resource: blockName(b) });
      }
    }
  ),
  R(
    "TF-005",
    "Bucket policy grants wildcard principal",
    "critical",
    "high",
    true,
    "Principal \"*\" in an S3 bucket policy exposes the bucket to any AWS account (unauthenticated if combined with an allowed action) — the classic public-data breach.",
    "Restrict principals:\n\n```hcl\npolicy = jsonencode({\n  Statement = [{\n    Effect = \"Allow\"\n    Principal = { AWS = \"arn:aws:iam::123456789012:role/reader\" }\n    Action = [\"s3:GetObject\"]\n    Resource = [\"${aws_s3_bucket.data.arn}/*\"]\n  }]\n})\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-bucket-policy-public.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_s3_bucket_policy", "aws_s3_bucket")) {
        const policy = b.body.policy;
        if (!policy) continue;
        const found = scanPolicy(policy);
        if (found.principals.some(isWildcard)) {
          const p = tfFind(ctx, b, "Principal");
          ctx.report({ ruleId: "TF-005", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-006",
    "Security group ingress open to the internet",
    "high",
    "high",
    true,
    "ingress allowed from 0.0.0.0/0 (or ::/0) exposes the port range to the whole internet. Admin ports get a dedicated critical rule; this one covers the rest.",
    "Restrict sources to known CIDRs or prefix lists:\n\n```hcl\ncidr_blocks = [\"10.0.0.0/8\"]\n```",
    "https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html",
    (ctx) => checkSgIngress(ctx, "TF-006", false)
  ),
  R(
    "TF-007",
    "Admin ports (SSH/RDP) or all ports open to the internet",
    "critical",
    "high",
    true,
    "Port 22 or 3389 (or the full 0-65535 range) reachable from 0.0.0.0/0 or ::/0 is the most-bred botnet entrypoint: brute-force SSH and RDP-pivoting start here.",
    "Use SSM/VPN instead of direct admin exposure:\n\n```hcl\ningress {\n  from_port   = 443\n  to_port     = 443\n  protocol    = \"tcp\"\n  cidr_blocks = [\"10.0.0.0/8\"]\n}\n```",
    "https://docs.aws.amazon.com/securityhub/latest/userguide/vpc-controls.html",
    (ctx) => checkSgIngress(ctx, "TF-007", true)
  ),
  R(
    "TF-008",
    "RDS instance publicly accessible",
    "high",
    "high",
    true,
    "publicly_accessible = true places the database endpoint on a public IP; combined with permissive SGs it is routinely scanned and exploited.",
    "```hcl\nresource \"aws_db_instance\" \"db\" {\n  publicly_accessible = false\n}\n```",
    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_db_instance", "aws_rds_cluster")) {
        if (b.body.publicly_accessible === undefined) continue;
        if (scalar(b.body.publicly_accessible) === true || str(b.body.publicly_accessible) === "true") {
          const p = tfFind(ctx, b, "publicly_accessible");
          ctx.report({ ruleId: "TF-008", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-009",
    "RDS storage encryption disabled",
    "medium",
    "high",
    true,
    "storage_encrypted = false (or omitted) leaves database files unencrypted at rest; it cannot be toggled later without a migration.",
    "```hcl\nresource \"aws_db_instance\" \"db\" {\n  storage_encrypted = true\n}\n```",
    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_db_instance", "aws_rds_cluster")) {
        const v = b.body.storage_encrypted;
        const off = v === undefined ? false : scalar(v) === false || str(v) === "false";
        if (off) {
          const p = tfFind(ctx, b, "storage_encrypted");
          ctx.report({ ruleId: "TF-009", line: p.line, column: p.column, resource: blockName(b) });
        } else if (v === undefined) {
          ctx.report({ ruleId: "TF-009", line: b.line || 1, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-010",
    "IAM policy uses Action \"*\"",
    "high",
    "high",
    true,
    "Action \"*\" grants every action the principal can ever perform; any new AWS capability becomes auto-approved. Handles both literal JSON and jsonencode() forms.",
    "Enumerate least-privilege actions:\n\n```hcl\npolicy = jsonencode({\n  Statement = [{ Effect = \"Allow\", Action = [\"s3:GetObject\"], Resource = [aws_s3_bucket.data.arn] }]\n})\n```",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    (ctx) => {
      for (const b of iamPolicyBlocks(ctx)) {
        const found = scanPolicy(b.body.policy ?? b.body.inline_policy);
        if (found.actions.some(isWildcard)) {
          const p = tfFind(ctx, b, "Action");
          ctx.report({ ruleId: "TF-010", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-011",
    "IAM policy uses Resource \"*\"",
    "high",
    "high",
    true,
    "Resource \"*\" widens every matching action to all accounts' objects of that type; combined with Action:* it is admin.",
    "Scope resources:\n\n```hcl\nResource = [aws_s3_bucket.data.arn, \"${aws_s3_bucket.data.arn}/*\"]\n```",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    (ctx) => {
      for (const b of iamPolicyBlocks(ctx)) {
        const found = scanPolicy(b.body.policy ?? b.body.inline_policy);
        if (found.resources.some(isWildcard)) {
          const p = tfFind(ctx, b, "Resource");
          ctx.report({ ruleId: "TF-011", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-012",
    "Weak IAM account password policy",
    "medium",
    "high",
    true,
    "minimum_password_policy below 14 chars or missing require_uppercase/lowercase/number/symbol/expire weakens the console login floor for the whole account.",
    "```hcl\nresource \"aws_iam_account_password_policy\" \"strict\" {\n  minimum_password_length        = 14\n  require_symbols                = true\n  require_numbers                = true\n  require_uppercase_characters   = true\n  require_lowercase_characters   = true\n}\n```",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_iam_account_password_policy")) {
        const len = toNum(b.body.minimum_password_length);
        const problems: string[] = [];
        if (len === null || len < 14) problems.push("length<14");
        for (const k of ["require_symbols", "require_numbers", "require_uppercase_characters", "require_lowercase_characters"]) {
          if (b.body[k] === undefined || scalar(b.body[k]) === false) problems.push(k);
        }
        if (problems.length > 0) {
          const p = tfFind(ctx, b, "resource \"aws_iam_account_password_policy\"");
          ctx.report({ ruleId: "TF-012", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-013",
    "Variable default looks like a secret",
    "high",
    "medium",
    false,
    "A variable whose name suggests a credential carries a literal (non-interpolated, non-placeholder) default — it lands in state files and plan JSON even when unused.",
    "Remove literal defaults; read from a secret manager or TF_VAR_* at runtime:\n\n```hcl\nvariable \"db_password\" {\n  type      = string\n  sensitive = true\n  # no default\n}\n```",
    "https://developer.hashicorp.com/terraform/language/values/variables",
    (ctx) => {
      for (const b of ctx.tf?.blocks.filter((x) => x.blockType === "variable") ?? []) {
        const dflt = b.body.default;
        if (dflt === undefined) continue;
        const v = String(scalar(dflt) ?? "");
        const name = b.labels[0] ?? "";
        if (v && keyLooksSecret(name) && isSecretLiteral(v)) {
          const p = tfFind(ctx, b, "default");
          ctx.report({ ruleId: "TF-013", line: p.line, column: p.column, resource: `variable.${name}` });
        }
      }
    }
  ),
  R(
    "TF-014",
    "GCS bucket exposes allUsers",
    "critical",
    "high",
    true,
    "google_storage_bucket_iam_member/binding granting allUsers (or allAuthenticatedUsers) makes bucket data public on the internet.",
    "Bind concrete members instead:\n\n```hcl\nresource \"google_storage_bucket_iam_member\" \"reader\" {\n  role   = \"roles/storage.objectViewer\"\n  member = \"group:team@example.com\"\n}\n```",
    "https://cloud.google.com/storage/docs/access-control/iam",
    (ctx) => {
      for (const b of resources(ctx, "google_storage_bucket_iam_member", "google_storage_bucket_iam_binding")) {
        const member = str(b.body.member);
        const members = Array.isArray(b.body.members) ? (b.body.members as unknown[]).map(String) : [member];
        const hit = members.find((m) => m.trim() === "allUsers" || m.trim() === "allAuthenticatedUsers");
        if (hit) {
          const p = tfFind(ctx, b, hit.trim());
          ctx.report({ ruleId: "TF-014", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-015",
    "GCP firewall allows 0.0.0.0/0",
    "high",
    "high",
    true,
    "google_compute_firewall with source_ranges including 0.0.0.0/0 opens the allowed ports to the internet, bypassing the network perimeter.",
    "```hcl\nresource \"google_compute_firewall\" \"allow-internal\" {\n  source_ranges = [\"10.128.0.0/9\"]\n}\n```",
    "https://cloud.google.com/vpc/docs/firewalls",
    (ctx) => {
      for (const b of resources(ctx, "google_compute_firewall")) {
        const ranges = strList(b.body.source_ranges);
        if (bodies(b.body, "allow").length > 0 && ranges.some(isOpenCidr)) {
          const p = tfFind(ctx, b, "0.0.0.0/0");
          ctx.report({ ruleId: "TF-015", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-016",
    "AKS API server publicly reachable",
    "medium",
    "medium",
    true,
    "azurerm_kubernetes_cluster without enable_private_cluster (or with public_network_access enabled) exposes the k8s API server on a public IP — the first target for kube API brute-force.",
    "```hcl\nresource \"azurerm_kubernetes_cluster\" \"aks\" {\n  private_cluster_enabled = true\n  api_server_authorized_ip_ranges = [\"10.0.0.0/8\"]\n}\n```",
    "https://learn.microsoft.com/azure/aks/api-server-security",
    (ctx) => {
      for (const b of resources(ctx, "azurerm_kubernetes_cluster")) {
        const priv = scalar(b.body.private_cluster_enabled);
        if (priv !== true) {
          const p = tfFind(ctx, b, "private_cluster_enabled");
          ctx.report({ ruleId: "TF-016", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-017",
    "AKS secrets not stored in Key Vault",
    "low",
    "high",
    true,
    "Without key_vault_secrets_provider (Secrets Store CSI add-on), Kubernetes Secrets live only in etcd, outside Key Vault access policies and rotation.",
    "```hcl\nresource \"azurerm_kubernetes_cluster\" \"aks\" {\n  key_vault_secrets_provider {\n    secret_rotation_enabled = true\n  }\n}\n```",
    "https://learn.microsoft.com/azure/aks/csi-secrets-store-driver",
    (ctx) => {
      for (const b of resources(ctx, "azurerm_kubernetes_cluster")) {
        if (bodies(b.body, "key_vault_secrets_provider").length === 0) {
          ctx.report({ ruleId: "TF-017", line: b.line || 1, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-018",
    "null_resource with local-exec provisioner",
    "medium",
    "medium",
    false,
    "local-exec runs arbitrary shell on the machine running terraform — an unreviewed supply-chain path that also makes plans non-portable and destroys idempotency.",
    "Prefer provider-native resources or a controlled CI step:\n\n```hcl\n# instead of null_resource+local-exec, use:\nresource \"aws_instance\" \"app\" { /* ... */ }\n```",
    "https://developer.hashicorp.com/terraform/language/resources/provisioners/local-exec",
    (ctx) => {
      for (const b of resources(ctx, "null_resource")) {
        const provisioners = bodies(b.body, "provisioner");
        if (provisioners.length > 0) {
          const p = tfFind(ctx, b, "local-exec");
          ctx.report({ ruleId: "TF-018", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
  R(
    "TF-019",
    "Provider without version constraint",
    "medium",
    "high",
    false,
    "A provider block with no version (and no required_providers pin) accepts any future major release — provider 4→5 style breaking changes silently alter infra.",
    "```hcl\nterraform {\n  required_providers {\n    aws = { source = \"hashicorp/aws\", version = \"~> 5.0\" }\n  }\n}\n```",
    "https://developer.hashicorp.com/terraform/language/files/dependency-lock",
    (ctx) => {
      const required = new Set<string>();
      for (const b of ctx.tf?.blocks.filter((x) => x.blockType === "terraform") ?? []) {
        for (const rp of bodies(b.body, "required_providers")) {
          for (const [name, spec] of Object.entries(rp)) {
            const version = isPlainObject(spec) ? String((spec as Record<string, unknown>).version ?? "") : String(spec);
            if (version) required.add(name);
          }
        }
      }
      for (const b of ctx.tf?.blocks.filter((x) => x.blockType === "provider" && x.labels.length > 0) ?? []) {
        const name = b.labels[0];
        if (!name || required.has(name)) continue;
        if (str(b.body.version) === "") {
          const p = tfFind(ctx, b, `provider "${name}"`);
          ctx.report({ ruleId: "TF-019", line: p.line, column: p.column, resource: `provider.${name}` });
        }
      }
    }
  ),
  R(
    "TF-020",
    "Registry module without version pin",
    "medium",
    "high",
    false,
    "A module block sourced from the registry without version = fetches the latest release on every init — upstream changes roll into your infra unreviewed.",
    "```hcl\nmodule \"vpc\" {\n  source  = \"terraform-aws-modules/vpc/aws\"\n  version = \"5.7.1\"\n}\n```",
    "https://developer.hashicorp.com/terraform/language/modules/sources",
    (ctx) => {
      for (const b of ctx.tf?.blocks.filter((x) => x.blockType === "module") ?? []) {
        const src = str(b.body.source);
        const localish = src.startsWith("./") || src.startsWith("../") || src.startsWith("/") || src.startsWith("git:") || src.includes("git@");
        if (!localish && str(b.body.version) === "") {
          const p = tfFind(ctx, b, "source");
          ctx.report({ ruleId: "TF-020", line: p.line, column: p.column, resource: `module.${b.labels[0]}` });
        }
      }
    }
  ),
  R(
    "TF-021",
    "Security group egress open to the internet",
    "low",
    "low",
    true,
    "Egress 0.0.0.0/0 allows any outbound destination; a compromised instance can exfiltrate or beacon freely. Often intentional — verify before fixing.",
    "Restrict egress to needed CIDRs / prefix lists:\n\n```hcl\negress {\n  from_port   = 443\n  to_port     = 443\n  protocol    = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"] # or specific prefix list\n}\n```",
    "https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_security_group")) {
        for (const e of bodies(b.body, "egress")) {
          const cidrs = [...strList(e.cidr_blocks), ...strList(e.ipv6_cidr_blocks)];
          if (cidrs.some((c) => isOpenCidr(c) || isIpv6Open(c))) {
            const p = tfFind(ctx, b, "egress");
            ctx.report({ ruleId: "TF-021", line: p.line, column: p.column, resource: blockName(b) });
          }
        }
      }
    }
  ),
  R(
    "TF-022",
    "Bucket policy grants wildcard Action",
    "high",
    "high",
    true,
    "Action \"*\" inside aws_s3_bucket_policy grants every S3 operation on the matched resources to the stated principal.",
    "```hcl\npolicy = jsonencode({\n  Statement = [{ Effect = \"Allow\", Action = [\"s3:GetObject\"], Resource = [...] }]\n})\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html",
    (ctx) => {
      for (const b of resources(ctx, "aws_s3_bucket_policy")) {
        const found = scanPolicy(b.body.policy);
        if (found.actions.some(isWildcard)) {
          const p = tfFind(ctx, b, "Action");
          ctx.report({ ruleId: "TF-022", line: p.line, column: p.column, resource: blockName(b) });
        }
      }
    }
  ),
];

function iamPolicyBlocks(ctx: RuleContext): TfBlock[] {
  return resources(ctx, "aws_iam_policy", "aws_iam_role_policy", "aws_iam_group_policy", "aws_iam_user_policy", "aws_iam_openid_connect_provider");
}

function cidrNeedle(ctx: RuleContext, b: TfBlock, startFrom: number): { line: number; column?: number } {
  // Prefer the exact open-CIDR literal line; fall back to the block header.
  const v4 = ctx.findLine('"0.0.0.0/0"', startFrom, b.endLine || ctx.lines.length);
  const v6 = ctx.findLine('"::/0"', startFrom, b.endLine || ctx.lines.length);
  const hit = v4 > 0 ? v4 : v6;
  if (hit > 0) {
    const needle = v4 > 0 ? "0.0.0.0/0" : "::/0";
    const col = (ctx.lines[hit - 1] ?? "").indexOf(needle);
    return { line: hit, column: col >= 0 ? col + 1 : undefined };
  }
  return { line: b.line || 1 };
}

/** Open-ingress shared logic for TF-006/TF-007 across both SG resource styles. */
function checkSgIngress(ctx: RuleContext, ruleId: string, adminOnly: boolean): void {
  for (const b of resources(ctx, "aws_security_group", "aws_vpc_security_group_ingress_rule")) {
    if (b.labels[0]?.includes("aws_vpc_security_group_ingress_rule")) {
      const cidrs = [...strList(b.body.cidr_ipv4), ...strList(b.body.cidr_ipv6)];
      const open = cidrs.some((c) => isOpenCidr(c) || isIpv6Open(c));
      if (!open) continue;
      const from = toNum(b.body.from_port);
      const to = toNum(b.body.to_port);
      const allPorts = (from === 0 && to === 0) || str(b.body.ip_protocol) === "-1";
      const admin = allPorts || isAdminPort(from, to);
      if (adminOnly === admin) {
        const p = tfFind(ctx, b, "cidr");
        ctx.report({ ruleId, line: p.line, column: p.column, resource: blockName(b) });
      }
      continue;
    }
    let searchFrom = b.line;
    for (const ing of bodies(b.body, "ingress")) {
      const cidrs = [...strList(ing.cidr_blocks), ...strList(ing.ipv6_cidr_blocks)];
      if (!cidrs.some((c) => isOpenCidr(c) || isIpv6Open(c))) {
        continue;
      }
      const from = toNum(ing.from_port);
      const to = toNum(ing.to_port);
      const allPorts = from === 0 && to === 0;
      const admin = allPorts || isAdminPort(from, to);
      const p = cidrNeedle(ctx, b, searchFrom);
      if (adminOnly === admin) {
        ctx.report({ ruleId, line: p.line, column: p.column, resource: blockName(b) });
      }
      searchFrom = p.line + 1;
    }
  }
}
