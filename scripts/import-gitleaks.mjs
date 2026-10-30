// Converts the vendored gitleaks rules (MIT, see vendor/gitleaks/LICENSE) into src/rules/gitleaks.json.
// Go RE2 syntax is translated to JavaScript; every rule is compiled here, and rules that can't be
// translated are listed rather than silently dropped.
//   node scripts/import-gitleaks.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { parse } from "smol-toml";

const root = new URL("../", import.meta.url);
const toml = parse(readFileSync(new URL("vendor/gitleaks/gitleaks.toml", root), "utf8"));
const commit = readFileSync(new URL("vendor/gitleaks/COMMIT", root), "utf8").trim();

const POSIX = {
  "[:alnum:]": "a-zA-Z0-9",
  "[:alpha:]": "a-zA-Z",
  "[:digit:]": "0-9",
  "[:upper:]": "A-Z",
  "[:lower:]": "a-z",
  "[:xdigit:]": "0-9a-fA-F",
  "[:space:]": "\\s",
  "[:word:]": "\\w",
  "[:punct:]": "!-\\/:-@\\[-`{-~",
};

/**
 * RE2 → JavaScript that compiles on Node 22, which has no scoped regex modifiers.
 * - (?i) and (?i:…) make the whole pattern case-insensitive
 * - (?-i:…) becomes a plain group (it can only have narrowed a case-insensitive pattern)
 * - (?s:…) makes the whole pattern dot-all
 * Each change can only widen a match, never miss one; entropy and allowlists still apply.
 */
function translate(re) {
  let ci = false;
  let dotAll = false;
  let out = re
    .replace(/\(\?i\)/g, () => ((ci = true), ""))
    .replace(/\(\?i:/g, () => ((ci = true), "(?:"))
    .replace(/\(\?-i:/g, "(?:")
    .replace(/\(\?s:/g, () => ((dotAll = true), "(?:"));
  out = out.replace(/\(\?P</g, "(?<");
  for (const [posix, js] of Object.entries(POSIX)) out = out.split(posix).join(js);
  out = out.replace(/\\z/g, "$").replace(/\\A/g, "^");
  const leftover = /\(\?[a-zA-Z-]+[:)]/.exec(out);
  if (leftover) throw new Error(`unsupported regex flag group ${leftover[0]}`);
  return { source: out, flags: `${ci ? "i" : ""}${dotAll ? "s" : ""}` };
}

function compile(re, where, failures) {
  try {
    const t = translate(re);
    new RegExp(t.source, t.flags);
    return t;
  } catch (err) {
    failures.push(`${where}: ${err.message}`);
    return undefined;
  }
}

const failures = [];
const skipped = [];
const rules = [];
for (const r of toml.rules) {
  if (!r.regex) {
    skipped.push(`${r.id} (matches file paths only)`);
    continue;
  }
  const regex = compile(r.regex, r.id, failures);
  if (!regex) continue;
  const allow = (r.allowlists ?? []).map((a, i) => ({
    target: a.regexTarget ?? "secret",
    condition: a.condition ?? "OR",
    regexes: (a.regexes ?? []).map((x) => compile(x, `${r.id} allowlist ${i}`, failures)).filter(Boolean),
    stopwords: (a.stopwords ?? []).map((s) => s.toLowerCase()),
    hasPaths: (a.paths ?? []).length > 0,
  }));
  rules.push({
    id: r.id,
    description: r.description,
    regex,
    ...(r.entropy !== undefined ? { entropy: r.entropy } : {}),
    ...(r.secretGroup !== undefined ? { secretGroup: r.secretGroup } : {}),
    keywords: (r.keywords ?? []).map((k) => k.toLowerCase()),
    // Path-only allowlist entries don't apply to chat history, so they're dropped.
    allowlists: allow.filter((a) => a.regexes.length > 0 || a.stopwords.length > 0),
  });
}

const global = {
  regexes: (toml.allowlist?.regexes ?? []).map((x) => compile(x, "global allowlist", failures)).filter(Boolean),
  stopwords: (toml.allowlist?.stopwords ?? []).map((s) => s.toLowerCase()),
};

if (failures.length > 0) {
  console.error(`Could not translate ${failures.length} pattern(s):\n  ${failures.join("\n  ")}`);
  process.exit(1);
}
const out = {
  source: `gitleaks config/gitleaks.toml at commit ${commit} (MIT License, Copyright (c) 2019 Zachary Rice)`,
  rules,
  allowlist: global,
};
writeFileSync(new URL("src/rules/gitleaks.json", root), `${JSON.stringify(out, null, 1)}\n`);
console.log(`wrote ${rules.length} rules (${skipped.length} path-only rules skipped: ${skipped.join(", ")})`);
