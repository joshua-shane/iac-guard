import type { DirRule, Rule } from "./types.js";
import { dockerfileRules } from "./rules/dockerfile.js";
import { kubernetesRules, kubernetesDirRules } from "./rules/kubernetes.js";
import { terraformRules } from "./rules/terraform.js";
import { cloudformationRules } from "./rules/cloudformation.js";

export const ALL_RULES: Rule[] = [...dockerfileRules, ...kubernetesRules, ...terraformRules, ...cloudformationRules];

export const DIR_RULES: DirRule[] = [...kubernetesDirRules];

/** Rule metadata without closures — safe for JSON/SARIF/docs output. */
export interface RuleMeta {
  id: string;
  title: string;
  severity: Rule["severity"];
  confidence: Rule["confidence"];
  kinds: Rule["kinds"];
  planMode: boolean;
  description: string;
  remediation: string;
  referenceUrl: string;
}

export function allRuleMeta(): RuleMeta[] {
  const dirMeta: RuleMeta[] = DIR_RULES.map((r) => ({
    id: r.id,
    title: r.title,
    severity: r.severity,
    confidence: r.confidence,
    kinds: ["kubernetes"],
    planMode: false,
    description: r.description,
    remediation: r.remediation,
    referenceUrl: r.referenceUrl,
  }));
  return [...ALL_RULES.map(strip), ...dirMeta];
}

function strip(r: Rule): RuleMeta {
  return {
    id: r.id,
    title: r.title,
    severity: r.severity,
    confidence: r.confidence,
    kinds: r.kinds,
    planMode: r.planMode === true,
    description: r.description,
    remediation: r.remediation,
    referenceUrl: r.referenceUrl,
  };
}

export function ruleById(id: string): Rule | DirRule | undefined {
  return ALL_RULES.find((r) => r.id === id) ?? DIR_RULES.find((r) => r.id === id);
}
