import type { Rule, RuleContext } from "../types.js";
import { isPlainObject } from "../parse/yaml.js";
import { posOf } from "./common.js";
import { isAdminPort, isOpenCidr, isIpv6Open } from "./common.js";

function docsOf(ctx: RuleContext): { d: { value: unknown }; i: number }[] {
  return (ctx.yaml?.docs ?? []).map((d, i) => ({ d, i }));
}

function cfnResources(doc: unknown): Record<string, Record<string, unknown>> | null {
  if (!isPlainObject(doc)) return null;
  const res = doc.Resources;
  if (!isPlainObject(res)) return null;
  return res as Record<string, Record<string, unknown>>;
}

/** PolicyDocument may be a real object or a JSON string in CFN. */
function policyDocEntries(pd: unknown): { actions: Set<string>; resources: Set<string> } {
  const out = { actions: new Set<string>(), resources: new Set<string>() };
  let parsed = pd;
  if (typeof pd === "string") {
    try {
      parsed = JSON.parse(pd);
    } catch {
      parsed = null;
    }
  }
  const stmts = isPlainObject(parsed) ? (Array.isArray(parsed.Statement) ? parsed.Statement : [parsed.Statement]) : Array.isArray(parsed) ? parsed : [];
  for (const s of stmts) {
    if (!isPlainObject(s)) continue;
    for (const key of ["Action", "NotAction"] as const) {
      const v = s[key];
      for (const item of Array.isArray(v) ? v : [v]) if (typeof item === "string") out.actions.add(item);
    }
    for (const key of ["Resource", "NotResource"] as const) {
      const v = s[key];
      for (const item of Array.isArray(v) ? v : [v]) if (typeof item === "string") out.resources.add(item);
    }
  }
  return out;
}

const R = (
  id: string,
  title: string,
  severity: Rule["severity"],
  confidence: Rule["confidence"],
  description: string,
  remediation: string,
  referenceUrl: string,
  check: (ctx: RuleContext) => void
): Rule => ({ id, title, severity, confidence, description, remediation, referenceUrl, kinds: ["cloudformation"], check });

/** Collect ingress permission objects from SG and SGIngress resources with their paths. */
function ingressPerms(
  doc: unknown
): { id: string; idx: number; perm: Record<string, unknown>; standalone: boolean; propKey: string }[] {
  const out: { id: string; idx: number; perm: Record<string, unknown>; standalone: boolean; propKey: string }[] = [];
  const resources = cfnResources(doc);
  if (!resources) return out;
  for (const [id, res] of Object.entries(resources)) {
    if (!isPlainObject(res)) continue;
    const type = String(res.Type ?? "");
    const props = isPlainObject(res.Properties) ? res.Properties : {};
    if (type === "AWS::EC2::SecurityGroup") {
      for (const key of ["IpPermissions", "SecurityGroupIngress"] as const) {
        if (Array.isArray(props[key])) {
          (props[key] as unknown[]).forEach((p, idx) => {
            if (isPlainObject(p)) out.push({ id, idx, perm: p, standalone: false, propKey: key });
          });
        }
      }
    } else if (type === "AWS::EC2::SecurityGroupIngress") {
      out.push({ id, idx: 0, perm: props, standalone: true, propKey: "Properties" });
    }
  }
  return out;
}

export const cloudformationRules: Rule[] = [
  R(
    "CF-001",
    "Security group ingress open to 0.0.0.0/0",
    "high",
    "high",
    "CidrIp 0.0.0.0/0 on an ingress permission exposes the port range to the entire internet.",
    "Restrict the source:\n\n```yaml\nIpPermissions:\n  - CidrIp: 10.0.0.0/8\n    FromPort: 443\n    ToPort: 443\n    IpProtocol: tcp\n```",
    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-rules.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of ingressPerms(d.value)) {
          const cidr = p.perm.CidrIp;
          if (typeof cidr === "string" && isOpenCidr(cidr)) {
            const path = p.standalone
              ? ["Resources", p.id, "Properties", "CidrIp"]
              : ["Resources", p.id, "Properties", p.propKey, p.idx, "CidrIp"];
            const pos = posOf(ctx, i, path);
            ctx.report({ ruleId: "CF-001", line: pos.line, column: pos.column, resource: p.id });
          }
        }
      }
    }
  ),
  R(
    "CF-002",
    "Security group ingress open to ::/0",
    "high",
    "high",
    "CidrIpv6 ::/0 is the IPv6 equivalent of 0.0.0.0/0 — and stacks often forget it when IPv4 was locked down.",
    "Restrict or remove the IPv6 range:\n\n```yaml\nIpPermissions:\n  - CidrIpv6: fd00::/8\n```",
    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-rules.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of ingressPerms(d.value)) {
          const cidr = p.perm.CidrIpv6;
          if (typeof cidr === "string" && isIpv6Open(cidr)) {
            const path = p.standalone
              ? ["Resources", p.id, "Properties", "CidrIpv6"]
              : ["Resources", p.id, "Properties", p.propKey, p.idx, "CidrIpv6"];
            const pos = posOf(ctx, i, path);
            ctx.report({ ruleId: "CF-002", line: pos.line, column: pos.column, resource: p.id });
          }
        }
      }
    }
  ),
  R(
    "CF-003",
    "Admin ports open to the internet",
    "critical",
    "high",
    "SSH (22) or RDP (3389) — or a full 0-65535 range — reachable from 0.0.0.0/0 or ::/0 is a direct brute-force/escape runway.",
    "Use Systems Manager or a VPN:\n\n```yaml\nFromPort: 443\nToPort: 443\nCidrIp: 10.0.0.0/8\n```",
    "https://docs.aws.amazon.com/securityhub/latest/userguide/vpc-controls.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of ingressPerms(d.value)) {
          const open = (typeof p.perm.CidrIp === "string" && isOpenCidr(p.perm.CidrIp)) || (typeof p.perm.CidrIpv6 === "string" && isIpv6Open(p.perm.CidrIpv6));
          if (!open) continue;
          const from = Number(p.perm.FromPort);
          const to = Number(p.perm.ToPort);
          const allPorts = Number.isFinite(from) && from === 0 && to === 65535;
          if (allPorts || isAdminPort(Number.isFinite(from) ? from : null, Number.isFinite(to) ? to : null)) {
            const path = p.standalone
              ? ["Resources", p.id, "Properties", "FromPort"]
              : ["Resources", p.id, "Properties", p.propKey, p.idx, "FromPort"];
            const pos = posOf(ctx, i, path);
            ctx.report({ ruleId: "CF-003", line: pos.line, column: pos.column, resource: p.id });
          }
        }
      }
    }
  ),
  R(
    "CF-004",
    "IAM policy uses Action \"*\"",
    "high",
    "high",
    "Action \"*\" in a managed policy, inline policy, or role grants every API action — an admin shortcut that grows with AWS itself.",
    "Least privilege:\n\n```yaml\nPolicyDocument:\n  Statement:\n    - Effect: Allow\n      Action: [\"s3:GetObject\"]\n      Resource: !Sub arn:aws:s3:::${Bucket}/*\n```",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res)) continue;
          const type = String(res.Type ?? "");
          if (!/::(Role|Policy|User|Group)$/.test(type)) continue;
          const props = isPlainObject(res.Properties) ? res.Properties : {};
          const pd = props.Policies ?? props.ManagedPolicy ?? props.PolicyDocument ?? props;
          const entries = policyDocEntriesFromProps(pd);
          if (entries.actions.has("*")) {
            const pos = posOf(ctx, i, ["Resources", id]);
            ctx.report({ ruleId: "CF-004", line: pos.line, column: pos.column, resource: id });
          }
        }
      }
    }
  ),
  R(
    "CF-005",
    "IAM policy uses Resource \"*\"",
    "high",
    "high",
    "Resource \"*\" widens actions to every object of every account; combined with write actions it invites cross-account data exposure.",
    "Scope the ARN:\n\n```yaml\nResource: !Sub arn:aws:s3:::${Bucket}\n```",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res)) continue;
          const type = String(res.Type ?? "");
          if (!/::(Role|Policy|User|Group)$/.test(type)) continue;
          const props = isPlainObject(res.Properties) ? res.Properties : {};
          const entries = policyDocEntriesFromProps(props.Policies ?? props.ManagedPolicy ?? props.PolicyDocument ?? props);
          if (entries.resources.has("*")) {
            const pos = posOf(ctx, i, ["Resources", id]);
            ctx.report({ ruleId: "CF-005", line: pos.line, column: pos.column, resource: id });
          }
        }
      }
    }
  ),
  R(
    "CF-006",
    "IAM user with long-lived AccessKey",
    "critical",
    "high",
    "An AWS::IAM::AccessKey attached to a human/IAM user creates static long-lived credentials — the most-stolen artifact class in cloud breaches; roles with temporary credentials are the alternative.",
    "Delete the AccessKey resource; use IAM Identity Center + roles:\n\n```yaml\n# removed:\n# MyKey:\n#   Type: AWS::IAM::AccessKey\n```",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#manage-access-keys",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res)) continue;
          if (res.Type === "AWS::IAM::AccessKey") {
            const pos = posOf(ctx, i, ["Resources", id]);
            ctx.report({ ruleId: "CF-006", line: pos.line, column: pos.column, resource: id });
          }
        }
      }
    }
  ),
  R(
    "CF-007",
    "S3 bucket missing PublicAccessBlockConfiguration",
    "medium",
    "high",
    "Without all four PublicAccessBlock flags, any future public ACL or policy on the bucket takes effect immediately.",
    "```yaml\nPublicAccessBlockConfiguration:\n  BlockPublicAcls: true\n  BlockPublicPolicy: true\n  IgnorePublicAcls: true\n  RestrictPublicBuckets: true\n```",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res) || res.Type !== "AWS::S3::Bucket") continue;
          const props = isPlainObject(res.Properties) ? res.Properties : {};
          if (!isPlainObject(props.PublicAccessBlockConfiguration)) {
            const pos = posOf(ctx, i, ["Resources", id]);
            ctx.report({ ruleId: "CF-007", line: pos.line, column: pos.column, resource: id });
            continue;
          }
          const pabc = props.PublicAccessBlockConfiguration as Record<string, unknown>;
          for (const flag of ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]) {
            if (pabc[flag] !== true) {
              const pos = posOf(ctx, i, ["Resources", id, "Properties", "PublicAccessBlockConfiguration", flag]);
              ctx.report({ ruleId: "CF-007", line: pos.line, column: pos.column, resource: `${id} ${flag}` });
            }
          }
        }
      }
    }
  ),
  R(
    "CF-008",
    "RDS instance publicly accessible",
    "high",
    "high",
    "PubliclyAccessible: true assigns the DB endpoint a public address — scanners find it within minutes.",
    "```yaml\nPubliclyAccessible: false\n```",
    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res) || res.Type !== "AWS::RDS::DBInstance") continue;
          const props = isPlainObject(res.Properties) ? res.Properties : {};
          if (props.PubliclyAccessible === true) {
            const pos = posOf(ctx, i, ["Resources", id, "Properties", "PubliclyAccessible"]);
            ctx.report({ ruleId: "CF-008", line: pos.line, column: pos.column, resource: id });
          }
        }
      }
    }
  ),
  R(
    "CF-009",
    "RDS storage encryption disabled",
    "medium",
    "high",
    "StorageEncrypted is false or omitted: database files are unencrypted at rest and the toggle later requires a snapshot-copy migration.",
    "```yaml\nStorageEncrypted: true\n```",
    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res) || res.Type !== "AWS::RDS::DBInstance") continue;
          const props = isPlainObject(res.Properties) ? res.Properties : {};
          // Skip ReadReplica-style copies that inherit encryption; KmsKeyId implies intent.
          if (props.KmsKeyId === undefined && props.SourceDBInstanceIdentifier === undefined && props.StorageEncrypted !== true) {
            const path = props.StorageEncrypted === false ? ["Resources", id, "Properties", "StorageEncrypted"] : ["Resources", id];
            const pos = posOf(ctx, i, path);
            ctx.report({ ruleId: "CF-009", line: pos.line, column: pos.column, resource: id });
          }
        }
      }
    }
  ),
  R(
    "CF-010",
    "Stateful resource without DeletionPolicy",
    "low",
    "medium",
    "Stack deletion or rollback destroys databases/buckets silently. DeletionPolicy: Retain (or Snapshot) keeps the data.",
    "```yaml\nMyBucket:\n  Type: AWS::S3::Bucket\n  DeletionPolicy: Retain\n```",
    "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-attribute-deletionpolicy.html",
    (ctx) => {
      const stateful = /^(AWS::RDS::(DBInstance|DBCluster)|AWS::DynamoDB::Table|AWS::EC2::Volume|AWS::S3::Bucket|AWS::EFS::FileSystem)$/;
      for (const { d, i } of docsOf(ctx)) {
        const resources = cfnResources(d.value);
        if (!resources) continue;
        for (const [id, res] of Object.entries(resources)) {
          if (!isPlainObject(res) || typeof res.Type !== "string") continue;
          if (stateful.test(res.Type) && res.DeletionPolicy === undefined && res.UpdateReplacePolicy === undefined) {
            const pos = posOf(ctx, i, ["Resources", id]);
            ctx.report({ ruleId: "CF-010", line: pos.line, column: pos.column, resource: id });
          }
        }
      }
    }
  ),
];

function policyDocEntriesFromProps(pd: unknown): { actions: Set<string>; resources: Set<string> } {
  const merged = { actions: new Set<string>(), resources: new Set<string>() };
  const lists: unknown[] = [];
  if (Array.isArray(pd)) {
    // Policies: [{ PolicyDocument: {...} }]
    for (const item of pd) {
      if (isPlainObject(item) && item.PolicyDocument) lists.push(item.PolicyDocument);
      else lists.push(item);
    }
  } else {
    lists.push(pd);
  }
  for (const entry of lists) {
    const e = policyDocEntries(entry);
    e.actions.forEach((a) => merged.actions.add(a));
    e.resources.forEach((r) => merged.resources.add(r));
  }
  return merged;
}
