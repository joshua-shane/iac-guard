import type { DirRule, Rule, RuleContext, YamlDoc } from "../types.js";
import { isPlainObject } from "../parse/yaml.js";
import { eachContainer, podSpecRefs, posOf, resourceLabel } from "./common.js";
import { isSecretLiteral, keyLooksSecret } from "../util.js";

function getIn(value: unknown, path: (string | number)[]): unknown {
  let cur = value;
  for (const p of path) {
    if (Array.isArray(cur) && typeof p === "number") cur = cur[p];
    else if (isPlainObject(cur)) cur = cur[String(p)];
    else return undefined;
    if (cur === undefined || cur === null) return undefined;
  }
  return cur;
}

function docsOf(ctx: RuleContext): { d: YamlDoc; i: number }[] {
  return (ctx.yaml?.docs ?? []).map((d, i) => ({ d, i }));
}

function meta(d: YamlDoc): { kind: string; name: string; namespace: string } {
  const v = d.value as Record<string, unknown>;
  const m = isPlainObject(v.metadata) ? v.metadata : {};
  return { kind: String(v.kind ?? ""), name: String(m.name ?? "(unnamed)"), namespace: String(m.namespace ?? "") };
}

function reportDoc(ctx: RuleContext, ruleId: string, di: number, path: (string | number)[], resource: string): void {
  const p = posOf(ctx, di, path);
  ctx.report({ ruleId, line: p.line, column: p.column, resource });
}

const WORKLOAD_KINDS = new Set([
  "Pod",
  "Deployment",
  "StatefulSet",
  "DaemonSet",
  "ReplicaSet",
  "ReplicationController",
  "Job",
  "CronJob",
]);

const DANGEROUS_CAPS = new Set(["ALL", "SYS_ADMIN", "NET_ADMIN", "DAC_OVERRIDE", "SYS_PTRACE", "NET_RAW", "SECLINUX", "SYS_MODULE"]);
const ESCAPE_HOSTPATHS = ["/", "/etc", "/var/run/docker.sock", "/var/lib/docker", "/var/lib/kubelet", "/root"];

const R = (
  id: string,
  title: string,
  severity: Rule["severity"],
  confidence: Rule["confidence"],
  description: string,
  remediation: string,
  referenceUrl: string,
  check: (ctx: RuleContext) => void
): Rule => ({ id, title, severity, confidence, description, remediation, referenceUrl, kinds: ["kubernetes"], check });

export const kubernetesRules: Rule[] = [
  R(
    "K8S-001",
    "Privileged container",
    "critical",
    "high",
    "securityContext.privileged: true grants all capabilities and device access — effectively root on the node. A container escape becomes node compromise.",
    "Drop privileged mode; grant only required capabilities:\n\n```yaml\nsecurityContext:\n  privileged: false\n```",
    "https://kubernetes.io/docs/concepts/security/multi-tenancy/#always",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          if (getIn(c.container, ["securityContext", "privileged"]) === true) {
            reportDoc(ctx, "K8S-001", i, [...c.containerPath, "securityContext", "privileged"], resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-002",
    "allowPrivilegeEscalation enabled",
    "high",
    "high",
    "securityContext.allowPrivilegeEscalation: true lets a process gain more privileges than its parent (e.g. setuid), undoing non-root user settings.",
    "Set it to false (default is true unless runAsNonRoot):\n\n```yaml\nsecurityContext:\n  allowPrivilegeEscalation: false\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          if (getIn(c.container, ["securityContext", "allowPrivilegeEscalation"]) === true) {
            reportDoc(ctx, "K8S-002", i, [...c.containerPath, "securityContext", "allowPrivilegeEscalation"], resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-003",
    "runAsUser 0 (root)",
    "high",
    "high",
    "The container is explicitly configured to run as UID 0, reintroducing root inside the container runtime namespace.",
    "Pick an unprivileged UID:\n\n```yaml\nsecurityContext:\n  runAsUser: 10001\n  runAsNonRoot: true\n```",
    "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const uid = getIn(c.container, ["securityContext", "runAsUser"]);
          const podUid = getIn(c.spec, ["securityContext", "runAsUser"]);
          if (uid === 0) {
            reportDoc(ctx, "K8S-003", i, [...c.containerPath, "securityContext", "runAsUser"], resourceLabel(c));
          } else if ((uid === undefined || uid === null) && podUid === 0) {
            reportDoc(ctx, "K8S-003", i, [...c.specPath, "securityContext", "runAsUser"], resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-004",
    "runAsNonRoot not enforced",
    "medium",
    "low",
    "Without runAsNonRoot: true (at pod or container level), the kubelet accepts an image that starts as root even if USER said otherwise — the check is not enforced at admission here.",
    "Enforce non-root at the pod level:\n\n```yaml\nsecurityContext:\n  runAsNonRoot: true\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          const podNrn = getIn(p.spec, ["securityContext", "runAsNonRoot"]);
          if (podNrn === true) continue;
          const containers = (Array.isArray(p.spec.containers) ? p.spec.containers : []) as unknown[];
          const anyMissing = containers.some((c) => isPlainObject(c) && getIn(c, ["securityContext", "runAsNonRoot"]) !== true);
          if (anyMissing) reportDoc(ctx, "K8S-004", i, p.specPath, resourceLabel(p));
        }
      }
    }
  ),
  R(
    "K8S-005",
    "hostNetwork namespace shared",
    "high",
    "high",
    "spec.hostNetwork: true places the pod directly on the node's network stack — sniffing, port hijacking, and lateral movement become node-local.",
    "Remove hostNetwork unless the component is a host networking plugin, and restrict with RBAC:\n\n```yaml\nspec:\n  hostNetwork: false\n```",
    "https://kubernetes.io/docs/concepts/security/multi-tenancy/#always",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          if (getIn(p.spec, ["hostNetwork"]) === true) reportDoc(ctx, "K8S-005", i, [...p.specPath, "hostNetwork"], resourceLabel(p));
        }
      }
    }
  ),
  R(
    "K8S-006",
    "hostPID namespace shared",
    "medium",
    "high",
    "spec.hostPID: true lets the pod see (and signal/ptrace) every process on the node, exposing secrets in other containers' /proc.",
    "Disable hostPID unless a monitoring agent genuinely requires it:\n\n```yaml\nspec:\n  hostPID: false\n```",
    "https://kubernetes.io/docs/concepts/security/multi-tenancy/#never",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          if (getIn(p.spec, ["hostPID"]) === true) reportDoc(ctx, "K8S-006", i, [...p.specPath, "hostPID"], resourceLabel(p));
        }
      }
    }
  ),
  R(
    "K8S-007",
    "hostIPC namespace shared",
    "medium",
    "high",
    "spec.hostIPC: true gives the pod access to node-wide System V IPC and shared memory — data leakage and interference across workloads.",
    "Disable hostIPC unless required for a node agent:\n\n```yaml\nspec:\n  hostIPC: false\n```",
    "https://kubernetes.io/docs/concepts/security/multi-tenancy/#never",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          if (getIn(p.spec, ["hostIPC"]) === true) reportDoc(ctx, "K8S-007", i, [...p.specPath, "hostIPC"], resourceLabel(p));
        }
      }
    }
  ),
  R(
    "K8S-008",
    "Dangerous capability added",
    "high",
    "high",
    "Adding ALL/SYS_ADMIN/NET_ADMIN/DAC_OVERRIDE/SYS_PTRACE/SYS_MODULE grants kernel-level powers; SYS_ADMIN alone covers most known container escapes.",
    "Drop all capabilities and add back only the minimum:\n\n```yaml\nsecurityContext:\n  capabilities:\n    drop: [\"ALL\"]\n    add: [\"NET_BIND_SERVICE\"]\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const add = getIn(c.container, ["securityContext", "capabilities", "add"]);
          if (!Array.isArray(add)) return;
          add.forEach((cap, idx) => {
            if (DANGEROUS_CAPS.has(String(cap))) {
              reportDoc(ctx, "K8S-008", i, [...c.containerPath, "securityContext", "capabilities", "add", idx], `${resourceLabel(c)} ${cap}`);
            }
          });
        });
      }
    }
  ),
  R(
    "K8S-009",
    "Capabilities not dropped",
    "low",
    "medium",
    "The container keeps the default capability set (CAP_CHOWN, CAP_NET_RAW, …). Dropping ALL and adding back only what is needed shrinks the escape surface.",
    "Drop everything, add back the minimum:\n\n```yaml\nsecurityContext:\n  capabilities:\n    drop: [\"ALL\"]\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          if (c.initContainer) return;
          const drop = getIn(c.container, ["securityContext", "capabilities", "drop"]);
          if (!Array.isArray(drop) || !drop.map(String).includes("ALL")) {
            reportDoc(ctx, "K8S-009", i, c.containerPath, resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-010",
    "hostPath mount of escape-critical node path",
    "critical",
    "high",
    "Mounting /, /etc, /var/run/docker.sock, /var/lib/docker or /var/lib/kubelet into a container is a direct container-escape primitive: node config, credentials, or the runtime socket become writable.",
    "Remove the hostPath or scope it to a read-only, non-sensitive subdirectory:\n\n```yaml\nvolumes:\n  - name: data\n    hostPath:\n      path: /srv/app-data\n      type: Directory\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          const vols = getIn(p.spec, ["volumes"]);
          if (!Array.isArray(vols)) continue;
          vols.forEach((v, idx) => {
            const hp = getIn(v, ["hostPath", "path"]);
            if (typeof hp !== "string") return;
            const norm = hp.replace(/\/+$/, "") || "/";
            if (ESCAPE_HOSTPATHS.includes(norm) || (ESCAPE_HOSTPATHS.includes("/etc") && norm.startsWith("/etc/"))) {
              reportDoc(ctx, "K8S-010", i, [...p.specPath, "volumes", idx, "hostPath", "path"], `${resourceLabel(p)} volume ${String(getIn(v, ["name"]) ?? idx)}`);
            }
          });
        }
      }
    }
  ),
  R(
    "K8S-011",
    "hostPath mount of sensitive node path",
    "high",
    "medium",
    "Mounting /proc, /sys, /dev, /boot or /lib gives the container kernel interfaces and device nodes that weaken isolation.",
    "Avoid these hostPaths; use projected volumes or device plugins:\n\n```yaml\nsecurityContext:\n  privileged: false\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          const vols = getIn(p.spec, ["volumes"]);
          if (!Array.isArray(vols)) continue;
          vols.forEach((v, idx) => {
            const hp = getIn(v, ["hostPath", "path"]);
            if (typeof hp !== "string") return;
            const norm = hp.replace(/\/+$/, "") || "/";
            if (["/proc", "/sys", "/dev", "/boot", "/lib", "/usr/bin"].includes(norm) || norm.startsWith("/dev/")) {
              reportDoc(ctx, "K8S-011", i, [...p.specPath, "volumes", idx, "hostPath", "path"], `${resourceLabel(p)} volume ${String(getIn(v, ["name"]) ?? idx)}`);
            }
          });
        }
      }
    }
  ),
  R(
    "K8S-012",
    "Seccomp profile unconfined",
    "high",
    "high",
    "seccompProfile.type: Unconfined (or the annotation `seccomp.security.alpha.kubernetes.io/pod: unconfined`) disables syscall filtering — every kernel syscall becomes an attack surface.",
    "Use RuntimeDefault at minimum:\n\n```yaml\nsecurityContext:\n  seccompProfile:\n    type: RuntimeDefault\n```",
    "https://kubernetes.io/docs/tutorials/security/seccomp/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          const ann = getIn(d.value, ["metadata", "annotations"]) as Record<string, unknown> | undefined;
          if (ann && typeof ann["container.seccomp.security.alpha.kubernetes.io/pod"] === "string") {
            if (String(ann["container.seccomp.security.alpha.kubernetes.io/pod"]).includes("unconfined")) {
              reportDoc(ctx, "K8S-012", i, ["metadata", "annotations"], resourceLabel(p));
            }
          }
          const prof = getIn(p.spec, ["securityContext", "seccompProfile", "type"]);
          if (String(prof).toLowerCase() === "unconfined") {
            reportDoc(ctx, "K8S-012", i, [...p.specPath, "securityContext", "seccompProfile", "type"], resourceLabel(p));
          }
          eachContainer(d, (c) => {
            const cp = getIn(c.container, ["securityContext", "seccompProfile", "type"]);
            if (String(cp).toLowerCase() === "unconfined") {
              reportDoc(ctx, "K8S-012", i, [...c.containerPath, "securityContext", "seccompProfile", "type"], resourceLabel(c));
            }
          });
        }
      }
    }
  ),
  R(
    "K8S-013",
    "Writable root filesystem",
    "low",
    "medium",
    "readOnlyRootFilesystem is false or unset, so attackers can persist tools and modified binaries in the container filesystem.",
    "```yaml\nsecurityContext:\n  readOnlyRootFilesystem: true\nvolumeMounts:\n  - name: tmp\n    mountPath: /tmp\n```",
    "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const ro = getIn(c.container, ["securityContext", "readOnlyRootFilesystem"]);
          if (ro !== true) {
            const path = ro === false ? [...c.containerPath, "securityContext", "readOnlyRootFilesystem"] : c.containerPath;
            reportDoc(ctx, "K8S-013", i, path, resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-014",
    "Container has no CPU/memory limits",
    "low",
    "medium",
    "Without limits a runaway container starves the node (NoisyNeighbour) and defeats QoS-based eviction protection.",
    "```yaml\nresources:\n  requests: { cpu: 100m, memory: 128Mi }\n  limits: { cpu: 500m, memory: 512Mi }\n```",
    "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const lim = getIn(c.container, ["resources", "limits"]);
          if (!isPlainObject(lim) || Object.keys(lim).length === 0) {
            reportDoc(ctx, "K8S-014", i, c.containerPath, resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-015",
    "Image uses :latest or no tag",
    "medium",
    "high",
    "Mutable image tags make rollouts non-reproducible and let a registry-side retag silently change deployed code.",
    "```yaml\ncontainers:\n  - name: app\n    image: registry.example.com/app:1.4.2@sha256:<digest>\n```",
    "https://kubernetes.io/docs/concepts/containers/images/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const img = getIn(c.container, ["image"]);
          if (typeof img !== "string" || img.includes("@sha256:")) return;
          const slash = img.lastIndexOf("/");
          const colon = img.indexOf(":", slash + 1); // ignore registry host ports
          const tag = colon === -1 ? null : img.slice(colon + 1);
          if (tag === null || tag === "latest") {
            reportDoc(ctx, "K8S-015", i, [...c.containerPath, "image"], resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-016",
    "imagePullPolicy missing on versioned image",
    "low",
    "low",
    "Versioned tags default to IfNotPresent, so a retagged deployment may never pull. Pin by digest or set imagePullPolicy: Always.",
    "```yaml\ncontainers:\n  - name: app\n    image: app:1.2.3@sha256:<digest>\n    imagePullPolicy: IfNotPresent\n```",
    "https://kubernetes.io/docs/concepts/containers/images/#updating-images",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const img = getIn(c.container, ["image"]);
          const policy = getIn(c.container, ["imagePullPolicy"]);
          if (typeof img !== "string" || policy) return;
          const slash = img.lastIndexOf("/");
          const colon = img.indexOf(":", slash + 1);
          const tag = colon === -1 ? null : img.slice(colon + 1);
          if (tag && tag !== "latest" && !img.includes("@sha256:")) {
            reportDoc(ctx, "K8S-016", i, c.containerPath, resourceLabel(c));
          }
        });
      }
    }
  ),
  R(
    "K8S-017",
    "Literal secret in environment variable",
    "critical",
    "medium",
    "A secret-shaped variable name carries a literal value in the manifest; manifests are widely readable (git, kubectl get) unlike Secret references.",
    "Reference a Secret instead:\n\n```yaml\nenv:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef: { name: db-creds, key: password }\n```",
    "https://kubernetes.io/docs/concepts/configuration/secret/#best-practices",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        eachContainer(d, (c) => {
          const env = getIn(c.container, ["env"]);
          if (!Array.isArray(env)) return;
          env.forEach((e, idx) => {
            const name = String(getIn(e, ["name"]) ?? "");
            const val = getIn(e, ["value"]);
            if (name && keyLooksSecret(name) && typeof val === "string" && isSecretLiteral(val)) {
              reportDoc(ctx, "K8S-017", i, [...c.containerPath, "env", idx, "value"], `${resourceLabel(c)} env ${name}`);
            }
          });
        });
      }
    }
  ),
  R(
    "K8S-018",
    "Secret uses stringData",
    "high",
    "high",
    "stringData stores plaintext in etcd and manifests — identical exposure to writing the secret in the deployment, with a veneer of using a Secret.",
    "Move plaintext to base64 `data` produced from an external store / sealed-secrets flow:\n\n```yaml\nkind: Secret\ndata:\n  password: <base64-from-secret-manager>\n```",
    "https://kubernetes.io/docs/concepts/configuration/secret/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        if (meta(d).kind !== "Secret") continue;
        const sd = getIn(d.value, ["stringData"]);
        if (isPlainObject(sd) && Object.keys(sd).length > 0) {
          reportDoc(ctx, "K8S-018", i, ["stringData"], `Secret/${meta(d).name}`);
        }
      }
    }
  ),
  R(
    "K8S-019",
    "SA token auto-mounted for default service account",
    "medium",
    "low",
    "The pod runs under the `default` service account with automountServiceAccountToken unset/true, handing the API credential to any process in the pod even when it never calls the API.",
    "Disable automount and bind a least-privilege SA:\n\n```yaml\nspec:\n  serviceAccountName: my-app\n  automountServiceAccountToken: false\n```",
    "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        for (const p of podSpecRefs(d)) {
          const sa = getIn(p.spec, ["serviceAccountName"]) ?? getIn(p.spec, ["serviceAccount"]);
          const usesDefault = sa === undefined || sa === "" || sa === "default";
          const automount = getIn(p.spec, ["automountServiceAccountToken"]);
          if (usesDefault && automount !== false && getIn(d.value, ["automountServiceAccountToken"]) !== false) {
            reportDoc(ctx, "K8S-019", i, p.specPath, resourceLabel(p));
          }
        }
      }
    }
  ),
  R(
    "K8S-020",
    "Binding to cluster-admin",
    "critical",
    "high",
    "A ClusterRoleBinding to cluster-admin gives the bound subject full control of the cluster — every namespace, secrets, and the ability to create more admins.",
    "Bind a narrowly scoped ClusterRole instead:\n\n```yaml\nroleRef:\n  kind: ClusterRole\n  name: namespace-reader\n```",
    "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const m = meta(d);
        if (m.kind !== "ClusterRoleBinding") continue;
        if (String(getIn(d.value, ["roleRef", "name"])) === "cluster-admin") {
          reportDoc(ctx, "K8S-020", i, ["roleRef", "name"], `ClusterRoleBinding/${m.name}`);
        }
      }
    }
  ),
  R(
    "K8S-021",
    "RBAC rule uses wildcard",
    "high",
    "high",
    "verbs/apiGroups/resources containing `*` grants unrestricted (namespace or cluster) access — equivalent to admin on everything matched.",
    "Enumerate exact verbs and resources:\n\n```yaml\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"pods\"]\n    verbs: [\"get\", \"list\"]\n```",
    "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const m = meta(d);
        if (m.kind !== "ClusterRole" && m.kind !== "Role") continue;
        const rules = getIn(d.value, ["rules"]);
        if (!Array.isArray(rules)) continue;
        rules.forEach((rule, idx) => {
          for (const key of ["verbs", "apiGroups", "resources"] as const) {
            const list = getIn(rule, [key]);
            if (Array.isArray(list) && list.some((x) => String(x) === "*")) {
              reportDoc(ctx, "K8S-021", i, ["rules", idx, key], `${m.kind}/${m.name}`);
            }
          }
        });
      }
    }
  ),
  R(
    "K8S-022",
    "RBAC escalation verbs granted",
    "high",
    "high",
    "Verbs escalate, bind, or impersonate let the holder grant themselves higher privileges (privilege-escalation ladder inside RBAC).",
    "Remove these verbs unless the subject is a legitimate controller:\n\n```yaml\nverbs: [\"get\", \"list\", \"watch\"]\n```",
    "https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const m = meta(d);
        if (m.kind !== "ClusterRole" && m.kind !== "Role") continue;
        const rules = getIn(d.value, ["rules"]);
        if (!Array.isArray(rules)) continue;
        rules.forEach((rule, idx) => {
          const verbs = getIn(rule, ["verbs"]);
          if (!Array.isArray(verbs)) return;
          verbs.forEach((v, vi) => {
            if (["escalate", "bind", "impersonate"].includes(String(v))) {
              reportDoc(ctx, "K8S-022", i, ["rules", idx, "verbs", vi], `${m.kind}/${m.name}`);
            }
          });
        });
      }
    }
  ),
  R(
    "K8S-023",
    "Service externally reachable (LoadBalancer/NodePort)",
    "low",
    "high",
    "LoadBalancer/NodePort services publish workloads outside the cluster network boundary; combined with the wrong selector they expose admin panels and debug endpoints.",
    "Prefer ClusterIP + Ingress/Gateway with authN/Z:\n\n```yaml\nspec:\n  type: ClusterIP\n```",
    "https://kubernetes.io/docs/concepts/services-networking/service/#publishing-services-service-types",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const m = meta(d);
        if (m.kind !== "Service") continue;
        const type = getIn(d.value, ["spec", "type"]);
        if (type === "LoadBalancer" || type === "NodePort") {
          reportDoc(ctx, "K8S-023", i, ["spec", "type"], `Service/${m.name}`);
        }
      }
    }
  ),
  R(
    "K8S-024",
    "Ingress has no TLS block",
    "medium",
    "low",
    "No spec.tls entries: traffic reaches the ingress on plain HTTP unless TLS terminates elsewhere (e.g. a cloud LB in front). Verify before trusting this finding.",
    "```yaml\nspec:\n  tls:\n    - hosts: [app.example.com]\n      secretName: app-tls\n```",
    "https://kubernetes.io/docs/concepts/services-networking/ingress/#tls",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const m = meta(d);
        if (m.kind !== "Ingress") continue;
        const tls = getIn(d.value, ["spec", "tls"]);
        if (!Array.isArray(tls) || tls.length === 0) {
          reportDoc(ctx, "K8S-024", i, ["spec"], `Ingress/${m.name}`);
        }
      }
    }
  ),
  R(
    "K8S-025",
    "Ingress ssl-redirect disabled",
    "medium",
    "high",
    "The nginx ingress annotation ssl-redirect: \"false\" serves plain HTTP content instead of upgrading to HTTPS, enabling credential interception.",
    "```yaml\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"true\"\n```",
    "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/",
    (ctx) => {
      for (const { d, i } of docsOf(ctx)) {
        const m = meta(d);
        if (m.kind !== "Ingress") continue;
        const ann = getIn(d.value, ["metadata", "annotations"]);
        if (!isPlainObject(ann)) continue;
        for (const [k, v] of Object.entries(ann)) {
          if (/ssl-redirect$/.test(k) && String(v).toLowerCase() === "false") {
            reportDoc(ctx, "K8S-025", i, ["metadata", "annotations", k], `Ingress/${m.name}`);
          }
        }
      }
    }
  ),
];

export const kubernetesDirRules: DirRule[] = [
  {
    id: "K8S-026",
    title: "Namespace has no NetworkPolicy in scan",
    severity: "medium",
    confidence: "low",
    description:
      "HEURISTIC (directory-level): if the scanned set contains workloads and zero NetworkPolicy documents, those namespaces have no segmentation in this repo — any pod can talk to any other until a policy exists in-cluster. A policy may legitimately live in another repo, which is why confidence is low.",
    remediation:
      "Add a default-deny policy per namespace:\n\n```yaml\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress\nspec:\n  podSelector: {}\n  policyTypes: [\"Ingress\"]\n```",
    referenceUrl: "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
    check(files, report) {
      const k8sFiles = files.filter((f) => f.kind === "kubernetes");
      const hasNetworkPolicy = k8sFiles.some((f) => (f.yaml?.docs ?? []).some((d) => meta(d).kind === "NetworkPolicy"));
      if (hasNetworkPolicy) return;
      let anyWorkload = false;
      // Namespaces declared explicitly get the finding on their own document.
      const nsDocs: { f: (typeof k8sFiles)[number]; di: number; name: string }[] = [];
      // Otherwise attribute to the first workload seen per implied namespace.
      const implied = new Map<string, { f: (typeof k8sFiles)[number]; di: number; path: (string | number)[] }>();
      for (const f of k8sFiles) {
        f.yaml?.docs.forEach((d, di) => {
          const m = meta(d);
          if (m.kind === "Namespace") nsDocs.push({ f, di, name: m.name });
          if (!WORKLOAD_KINDS.has(m.kind)) return;
          anyWorkload = true;
          const ns = m.namespace || "default";
          if (!implied.has(ns)) {
            const path = m.namespace ? ["metadata", "namespace"] : ["metadata", "name"];
            implied.set(ns, { f, di, path });
          }
        });
      }
      if (!anyWorkload) return;
      if (nsDocs.length > 0) {
        for (const { f, di, name } of nsDocs) {
          report(f.file, di, ["metadata", "name"], `Namespace/${name}`);
        }
        return;
      }
      for (const [ns, loc] of implied) {
        report(loc.f.file, loc.di, loc.path, `Namespace ${ns} (no NetworkPolicy in scan)`);
      }
    },
  },
];
