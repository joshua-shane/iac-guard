import type { Rule, RuleContext } from "../types.js";
import { isSecretLiteral, keyLooksSecret } from "../util.js";

function eachFrom(ctx: RuleContext, cb: (line: number, image: string, col: number) => void): void {
  if (!ctx.docker) return;
  const aliases = new Set<string>();
  for (const ins of ctx.docker.instructions) {
    if (ins.directive !== "FROM") continue;
    let imageIdx = 0;
    if (ins.args[0]?.startsWith("--platform=")) imageIdx = 1;
    const image = ins.args[imageIdx] ?? "";
    if (!image || aliases.has(image.toLowerCase())) continue;
    const asIdx = ins.args.findIndex((a) => /^--(platform=)?/i.test(a) === false && a.toLowerCase() === "as");
    if (asIdx > imageIdx && ins.args[asIdx + 1]) aliases.add(ins.args[asIdx + 1].toLowerCase());
    const col = Math.max(1, (ctx.lines[ins.line - 1] ?? "").indexOf(image) + 1);
    cb(ins.line, image, col);
  }
}

function splitImage(image: string): { repo: string; tag: string | null; digest: string | null } {
  let rest = image;
  let digest: string | null = null;
  const at = rest.indexOf("@");
  if (at !== -1) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
  }
  let tag: string | null = null;
  const slash = rest.lastIndexOf("/");
  const colon = rest.indexOf(":", slash + 1);
  if (colon !== -1) {
    tag = rest.slice(colon + 1);
    rest = rest.slice(0, colon);
  }
  return { repo: rest, tag, digest };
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
): Rule => ({ id, title, severity, confidence, description, remediation, referenceUrl, kinds: ["dockerfile"], check });

export const dockerfileRules: Rule[] = [
  R(
    "DF-001",
    "Base image pinned to :latest",
    "medium",
    "high",
    "FROM uses the mutable `latest` tag; the same build produces different images over time, breaking reproducibility and allowing silent supply-chain changes.",
    "Pin an explicit version tag (ideally with a digest):\n\n```dockerfile\nFROM node:20.11.1-bookworm-slim@sha256:<digest>\n```",
    "https://docs.docker.com/build/cheatsheet/#best-practices",
    (ctx) => {
      eachFrom(ctx, (line, image, col) => {
        const { tag } = splitImage(image);
        if (tag === "latest") ctx.report({ ruleId: "DF-001", line, column: col, resource: image });
      });
    }
  ),
  R(
    "DF-002",
    "Base image has no tag",
    "medium",
    "high",
    "FROM omits a tag, which implicitly means `:latest` and is non-reproducible.",
    "Specify an explicit tag:\n\n```dockerfile\nFROM python:3.12.2-slim-bookworm\n```",
    "https://docs.docker.com/build/cheatsheet/#best-practices",
    (ctx) => {
      eachFrom(ctx, (line, image, col) => {
        const { tag, digest, repo } = splitImage(image);
        if (!tag && !digest && repo !== "scratch") ctx.report({ ruleId: "DF-002", line, column: col, resource: image });
      });
    }
  ),
  R(
    "DF-003",
    "Base image not pinned by digest",
    "low",
    "high",
    "Even versioned tags can be re-published upstream. A digest pin guarantees the exact bytes you audited.",
    "Add the image digest after the tag:\n\n```dockerfile\nFROM alpine:3.19@sha256:65742c11d92fa6844d0b9a13d39e042344f8c37144be0f38b03f1edc5521440a\n```",
    "https://docs.docker.com/build/cheatsheet/#best-practices",
    (ctx) => {
      eachFrom(ctx, (line, image, col) => {
        const { digest } = splitImage(image);
        if (!digest && !image.startsWith("scratch")) ctx.report({ ruleId: "DF-003", line, column: col, resource: image });
      });
    }
  ),
  R(
    "DF-004",
    "Container runs as root",
    "high",
    "high",
    "No USER instruction (or `USER root`/`USER 0`) means every process — including anything an attacker spawns through an app RCE — runs as UID 0 inside the container, easing container escape and host damage.",
    "Create and switch to an unprivileged user before the final CMD/ENTRYPOINT:\n\n```dockerfile\nRUN useradd -r -u 10001 appuser\nUSER appuser\n```",
    "https://docs.docker.com/develop/security-best-practices/#do-not-run-containers-as-root",
    (ctx) => {
      if (!ctx.docker) return;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "USER") continue;
        const u = ins.args[0] ?? "";
        if (/^(root|0)(:.*)?$/i.test(u)) {
          ctx.report({ ruleId: "DF-004", line: ins.line, resource: `USER ${u}` });
        }
      }
      if (!ctx.docker.hasUserInstruction) {
        ctx.report({ ruleId: "DF-004", line: 1, resource: "(no USER instruction)" });
      }
    }
  ),
  R(
    "DF-005",
    "ADD used with a remote URL",
    "medium",
    "high",
    "ADD auto-extracts archives and fetching a remote URL bypasses checksum verification; downloads may be tampered with in transit or replaced upstream. COPY is the explicit, safe primitive.",
    "Download with an integrity check in RUN, or fetch at deploy time:\n\n```dockerfile\nRUN curl -fsSL https://example.com/app.tar.gz -o /tmp/app.tar.gz \\\n && echo \"<sha256>  /tmp/app.tar.gz\" | sha256sum -c - \\\n && tar -xzf /tmp/app.tar.gz -C /opt\n```",
    "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#add-or-copy",
    (ctx) => {
      if (!ctx.docker) return;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "ADD") continue;
        if (ins.args.some((a) => /^https?:\/\//i.test(a) || /^ftp:\/\//i.test(a))) {
          ctx.report({ ruleId: "DF-005", line: ins.line, resource: ins.raw.slice(0, 60) });
        }
      }
    }
  ),
  R(
    "DF-006",
    "Secret-looking value in ENV/ARG",
    "critical",
    "medium",
    "ENV and ARG values persist in the built image (history and config), so hardcoded credentials are extractable by anyone with pull access.",
    "Never bake secrets into images. Inject at runtime and keep the Dockerfile clean:\n\n```dockerfile\n# build-time: pass non-secret config only\nARG APP_VERSION\n# runtime: docker run -e API_TOKEN=$API_TOKEN ...\n```",
    "https://docs.docker.com/develop/security-best-practices/#do-not-put-secrets-in-dockerfiles",
    (ctx) => {
      if (!ctx.docker) return;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "ENV" && ins.directive !== "ARG") continue;
        for (const tok of ins.args) {
          const eq = tok.indexOf("=");
          const key = eq === -1 ? tok : tok.slice(0, eq);
          const val = eq === -1 ? "" : tok.slice(eq + 1);
          if (val && keyLooksSecret(key) && isSecretLiteral(val.replace(/^["']|["']$/g, ""))) {
            ctx.report({ ruleId: "DF-006", line: ins.line, resource: `${ins.directive} ${key}` });
          }
        }
      }
    }
  ),
  R(
    "DF-007",
    "Piped remote script into shell",
    "critical",
    "high",
    "`curl ... | sh` (or wget|bash) executes unverified remote content during build — a supply-chain shortcut where any upstream compromise becomes your image.",
    "Download, verify a checksum, then execute:\n\n```dockerfile\nRUN curl -fsSL https://example.com/tool.sh -o /tmp/tool.sh \\\n && echo \"<sha256>  /tmp/tool.sh\" | sha256sum -c - \\\n && sh /tmp/tool.sh\n```",
    "https://safedep.io/curl-piped-to-shell",
    (ctx) => {
      if (!ctx.docker) return;
      const re = /\b(curl|wget)\b[^|;&&]*\|\s*(sudo\s+)?(sh|bash|zsh|python)\b/i;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "RUN") continue;
        if (re.test(ins.raw)) ctx.report({ ruleId: "DF-007", line: ins.line, resource: "RUN" });
      }
    }
  ),
  R(
    "DF-008",
    "World-writable permissions (chmod 777)",
    "medium",
    "high",
    "chmod 777 makes files/directories writable by every uid in the container, letting any compromised process plant executables or overwrite configs.",
    "Grant least privilege:\n\n```dockerfile\nRUN chmod 750 /opt/app && chown appuser:appuser /opt/app\n```",
    "https://docs.docker.com/develop/security-best-practices/",
    (ctx) => {
      if (!ctx.docker) return;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "RUN") continue;
        if (/\bchmod\s+(-[A-Za-z]+\s+)*(777|a\+rwx|\+rwx|0?777)/.test(ins.raw) || /\bchmod\s+R?\s*(-R\s+)?777\b/.test(ins.raw)) {
          ctx.report({ ruleId: "DF-008", line: ins.line, resource: "RUN chmod" });
        }
      }
    }
  ),
  R(
    "DF-009",
    "Risky port exposed",
    "medium",
    "high",
    "EXPOSE 22/2375/3389/6379 advertises SSH, the unauthenticated Docker daemon socket, RDP, or unprotected Redis. Docker 2375 in particular is root-equivalent on the host.",
    "Do not expose these ports from app containers; if a sidecar truly needs them, bind through a TLS-enabled or unix socket and restrict with host firewall rules:\n\n```dockerfile\nEXPOSE 8080\n```",
    "https://docs.docker.com/engine/security/protect-access/",
    (ctx) => {
      if (!ctx.docker) return;
      const bad = new Set(["22", "2375", "3389", "6379"]);
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "EXPOSE") continue;
        for (const a of ins.args) {
          const port = a.split("/")[0];
          if (bad.has(port)) ctx.report({ ruleId: "DF-009", line: ins.line, resource: `EXPOSE ${a}` });
        }
      }
    }
  ),
  R(
    "DF-010",
    "COPY/ADD of sensitive path",
    "high",
    "high",
    "Copying .ssh, .env, credentials files, or *.pem into the image bakes private keys and cloud credentials into a distributable artifact.",
    "Keep secrets out of the build context; mount them at runtime or use BuildKit secret mounts:\n\n```dockerfile\nRUN --mount=type=secret,id=ssh,target=/root/.ssh/id_rsa ssh-keyscan example.com > /etc/ssh/ssh_known_hosts\n```",
    "https://docs.docker.com/build/building/secrets/",
    (ctx) => {
      if (!ctx.docker) return;
      const re = /(^|[/\s])(\.?env|\.ssh|credentials|\.aws|\.npmrc|\.pypirc|id_rsa|id_ed25519)(\b|$)|\.pem$|\.key$/i;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "COPY" && ins.directive !== "ADD") continue;
        for (const a of ins.args) {
          if (a.startsWith("--")) continue;
          if (re.test(a)) {
            ctx.report({ ruleId: "DF-010", line: ins.line, resource: `${ins.directive} ${a}` });
            break;
          }
        }
      }
    }
  ),
  R(
    "DF-011",
    "Package installs unpinned or cache left in layer",
    "low",
    "medium",
    "apt/pip installs without version pins drift per build; leftover package caches inflate layers and keep index metadata around.",
    "Pin versions and clear the cache in the same RUN:\n\n```dockerfile\nRUN apt-get update \\\n && apt-get install -y --no-install-recommends curl=8.5.0-1 \\\n && rm -rf /var/lib/apt/lists/*\n```",
    "https://docs.docker.com/build/cheatsheet/#best-practices",
    (ctx) => {
      if (!ctx.docker) return;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "RUN") continue;
        const raw = ins.raw;
        const apt = /apt-get\s+install/.test(raw);
        const pip = /\bpip[23]?\s+install\b/.test(raw);
        if (apt && !/rm\s+-rf\s+\/var\/lib\/apt\/lists/.test(raw)) {
          ctx.report({ ruleId: "DF-011", line: ins.line, resource: "apt-get install" });
        } else if (pip && !/[=<>~]=/.test(raw) && !/requirements[^ ]*\.txt/.test(raw)) {
          ctx.report({ ruleId: "DF-011", line: ins.line, resource: "pip install" });
        }
      }
    }
  ),
  R(
    "DF-012",
    "No HEALTHCHECK",
    "low",
    "medium",
    "Without HEALTHCHECK, orchestrators only see process liveness, not whether the service actually answers — unhealthy containers keep receiving traffic.",
    "Add a lightweight readiness probe:\n\n```dockerfile\nHEALTHCHECK --interval=30s --timeout=3s CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1\n```",
    "https://docs.docker.com/reference/dockerfile/#healthcheck",
    (ctx) => {
      if (!ctx.docker) return;
      if (ctx.docker.instructions.length === 0) return;
      if (!ctx.docker.instructions.some((i) => i.directive === "HEALTHCHECK")) {
        ctx.report({ ruleId: "DF-012", line: 1, resource: ctx.file.split("/").pop() ?? ctx.file });
      }
    }
  ),
  R(
    "DF-013",
    "Private key file COPYed into image",
    "high",
    "low",
    "COPYing key material (*.pem, *.key, *.pfx, id_rsa) bakes long-lived credentials into image layers; removal in a later layer does not erase them.",
    "Use BuildKit secret mounts instead of COPY for keys:\n\n```dockerfile\n# keys: RUN --mount=type=secret,id=deploy_key,mode=0400 ssh -i /run/secrets/deploy_key ...\n```",
    "https://docs.docker.com/build/building/secrets/",
    (ctx) => {
      if (!ctx.docker) return;
      for (const ins of ctx.docker.instructions) {
        if (ins.directive !== "COPY") continue;
        if (/\.(pem|key|p12|pfx|jks)$/i.test(ins.raw) || /--chown=.*:root\b.*\.(pem|key)/i.test(ins.raw)) {
          ctx.report({ ruleId: "DF-013", line: ins.line, resource: "COPY key material" });
        }
      }
    }
  ),
];
