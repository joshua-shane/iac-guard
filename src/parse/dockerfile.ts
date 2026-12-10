import type { DockerInstruction, DockerfileModel } from "../types.js";

/**
 * Line-based Dockerfile parser. Handles line continuations (`\`), comments,
 * stage numbering for FROM, and quoted arguments. Findings are attributed to
 * the instruction's first physical line.
 */
export function parseDockerfile(content: string): DockerfileModel {
  const lines = content.split(/\r?\n/);
  const instructions: DockerInstruction[] = [];
  let stage = 0;
  let i = 0;
  while (i < lines.length) {
    const startLine = i + 1; // 1-based
    let joined = lines[i].trim();
    i++;
    if (joined === "" || joined.startsWith("#")) continue;

    // Gather continuations.
    while (joined.endsWith("\\")) {
      joined = joined.slice(0, -1).trimEnd();
      if (i < lines.length) {
        joined += " " + lines[i].trim();
        i++;
      } else {
        break;
      }
    }

    const sp = joined.search(/\s/);
    if (sp === -1) continue;
    const directive = joined.slice(0, sp).toUpperCase();
    const rest = joined.slice(sp + 1).trim();

    if (directive === "FROM") stage++;
    instructions.push({
      line: startLine,
      directive,
      args: tokenize(rest),
      raw: joined,
      stage,
    });
  }

  const userIns = instructions.filter((x) => x.directive === "USER");
  const lastUser = userIns[userIns.length - 1];
  let runsAsRoot = false;
  if (!lastUser) {
    runsAsRoot = true; // implicit root when no USER is ever set
  } else {
    const u = lastUser.args[0] ?? "";
    runsAsRoot = /^(root|0)(:.*)?$/i.test(u);
  }

  return { instructions, hasUserInstruction: userIns.length > 0, runsAsRoot };
}

/** Split on whitespace, honouring single/double quotes (quotes are removed). */
function tokenize(rest: string): string[] {
  const out: string[] = [];
  let cur = "";
  let has = false;
  let quote: string | null = null;
  for (const ch of rest) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      has = true;
    } else if (/\s/.test(ch)) {
      if (has) {
        out.push(cur);
        cur = "";
        has = false;
      }
    } else {
      cur += ch;
      has = true;
    }
  }
  if (has) out.push(cur);
  return out;
}
