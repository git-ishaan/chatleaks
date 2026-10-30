import { KEYWORDS, RULESET, type Rule } from "./rules/index.js";

export interface RawMatch {
  ruleId: string;
  secret: string;
  /** Offset of the secret in the scanned text. */
  index: number;
  /** Up to 300 characters around the match, for pairing related values (AWS key id + secret). */
  context: string;
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** The secret part of a match: the rule's secretGroup, else the first non-empty capture group, else the whole match. */
function secretOf(m: RegExpExecArray, rule: Rule): string | undefined {
  if (rule.secretGroup !== undefined && rule.secretGroup > 0) return m[rule.secretGroup];
  for (let i = 1; i < m.length; i++) if (m[i]) return m[i];
  return m[0];
}

function lineAround(text: string, index: number): string {
  const start = text.lastIndexOf("\n", index) + 1;
  const end = text.indexOf("\n", index);
  return text.slice(start, end === -1 ? text.length : end);
}

function allowedByRule(rule: Rule, secret: string, match: string, line: string): boolean {
  for (const a of rule.allowlists) {
    const target = a.target === "match" ? match : a.target === "line" ? line : secret;
    const lower = target.toLowerCase();
    const regexHit = a.regexes.length > 0 && a.regexes.some((re) => re.test(target));
    const stopHit = a.stopwords.length > 0 && a.stopwords.some((w) => lower.includes(w));
    const hit = a.condition === "AND" ? (a.regexes.length === 0 || regexHit) && (a.stopwords.length === 0 || stopHit) : regexHit || stopHit;
    if (hit) return true;
  }
  return false;
}

function allowedGlobally(secret: string): boolean {
  const lower = secret.toLowerCase();
  return RULESET.allowRegexes.some((re) => re.test(secret)) || RULESET.stopwords.some((w) => lower.includes(w));
}

/** Strings longer than this with no whitespace are binary blobs (base64 images, minified bundles), not chat text. */
const MAX_BLOB = 256 * 1024;

/** Every secret in `text`, after keyword prefiltering, entropy checks and allowlists. */
export function scanText(text: string): RawMatch[] {
  if (text.length === 0) return [];
  if (text.length > MAX_BLOB && !/\s/.test(text.slice(0, MAX_BLOB))) return [];
  const out: RawMatch[] = [];
  const rules = RULESET.rules;
  for (const ri of KEYWORDS.candidates(text)) {
    const rule = rules[ri] as Rule;
    rule.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.regex.exec(text)) !== null) {
      if (m[0].length === 0) {
        rule.regex.lastIndex++;
        continue;
      }
      const secret = secretOf(m, rule);
      if (!secret || secret.length < 8) continue;
      if (rule.entropy !== undefined && entropy(secret) < rule.entropy) continue;
      const index = m.index + Math.max(0, m[0].indexOf(secret));
      if (allowedGlobally(secret) || allowedByRule(rule, secret, m[0], lineAround(text, index))) continue;
      out.push({ ruleId: rule.id, secret, index, context: text.slice(Math.max(0, index - 150), index + secret.length + 150) });
    }
  }
  return dropOverlaps(out);
}

/**
 * When a generic rule and a specific rule match the same value, keep the specific one
 * (e.g. "openai-api-key" over "generic-api-key").
 */
function dropOverlaps(matches: RawMatch[]): RawMatch[] {
  const bySecret = new Map<string, RawMatch[]>();
  for (const m of matches) bySecret.set(`${m.index}:${m.secret}`, [...(bySecret.get(`${m.index}:${m.secret}`) ?? []), m]);
  const kept: RawMatch[] = [];
  for (const group of bySecret.values()) {
    const specific = group.filter((m) => !m.ruleId.startsWith("generic"));
    kept.push(specific[0] ?? (group[0] as RawMatch));
  }
  // A generic match that contains a specific secret (e.g. "Bearer sk-…") is the same leak.
  return kept.filter((m) => !(m.ruleId.startsWith("generic") && kept.some((o) => o !== m && !o.ruleId.startsWith("generic") && m.secret.includes(o.secret))));
}
