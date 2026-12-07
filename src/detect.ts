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

/** gitleaks semantics: an allowlist's regexes test its regexTarget; its stopwords always test the secret. */
function allowedByRule(rule: Rule, secret: string, match: string, line: string): boolean {
  const lowerSecret = secret.toLowerCase();
  for (const a of rule.allowlists) {
    const target = a.target === "match" ? match : a.target === "line" ? line : secret;
    const regexHit = a.regexes.length > 0 && a.regexes.some((re) => re.test(target));
    const stopHit = a.stopwords.length > 0 && a.stopwords.some((w) => lowerSecret.includes(w));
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

/** "sha256:<value>", "sha512-<value>": a hash digest (Docker, npm integrity, certificate pins), not a secret. */
const DIGEST_BEFORE = /sha(?:1|224|256|384|512)[:=-]\s*["']?$/i;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Placeholder passwords in examples: "secret123", "password", "changeme!". */
const WEAK_PASSWORD = /^["']?(?:secret|password|passw0rd|pass|test|changeme|admin|qwerty|letmein|example)\d*[!@#]?["']?$/i;
const WORD_CHAR = /[A-Za-z0-9_]/;
/** base64 of "bedrock.amazonaws.com": the fixed start of every short-lived Bedrock token, public on its own. */
const BEDROCK_PREFIX = "YmVkcm9jay5hbWF6b25hd3MuY29t";
/** A gitleaks rule definition quoted in a chat or grep output: regex = '''…'''. */
const RULE_DEFINITION = /\bregex\s*=\s*'''/;

/**
 * Values that match a rule but aren't secrets, all seen in real chat history: published example keys
 * (AWS documents its examples with "EXAMPLE" in them), YOUR_API_KEY placeholders, UUIDs (session and
 * request ids), public keys, GitHub token prefixes inside longer random strings, rule definitions
 * quoted from a scanner config, and the public Bedrock token prefix on its own.
 */
function notASecret(ruleId: string, secret: string, text: string, index: number): boolean {
  if (secret.includes("EXAMPLE") || /^your[_-]/i.test(secret) || secret === BEDROCK_PREFIX) return true;
  if (ruleId.includes("password") && WEAK_PASSWORD.test(secret)) return true;
  const before = text.slice(text.lastIndexOf("\n", index) + 1, index);
  if (RULE_DEFINITION.test(before)) return true;
  if (ruleId === "generic-api-key" && (UUID.test(secret) || /public[ _-]?key|pubkey/i.test(before))) return true;
  if (ruleId.startsWith("github-")) {
    const prev = text[index - 1] ?? "";
    const next = text[index + secret.length] ?? "";
    if (WORD_CHAR.test(prev) || WORD_CHAR.test(next)) return true;
  }
  return false;
}

/** How far a windowed rule looks around a keyword: before it (the name part) and after it (the value). */
const WINDOW_BEFORE = 80;
const WINDOW_AFTER = 260;

/** Every secret in `text`, after keyword prefiltering, entropy checks and allowlists. */
export function scanText(text: string): RawMatch[] {
  if (text.length === 0) return [];
  if (text.length > MAX_BLOB && !/\s/.test(text.slice(0, MAX_BLOB))) return [];
  const out: RawMatch[] = [];
  const rules = RULESET.rules;
  const { rules: candidates, windows } = KEYWORDS.candidates(text);
  for (const ri of candidates) {
    const rule = rules[ri] as Rule;
    const spans = windows.get(ri);
    if (!spans) {
      collect(rule, text, 0, text.length, out);
      continue;
    }
    // Merge overlapping windows around each keyword, then run the rule only inside them.
    // If a window cut a match short, run the rule once over the whole text instead.
    let cut = false;
    let start = -1;
    let end = -1;
    for (const p of spans) {
      const s = Math.max(0, p - WINDOW_BEFORE);
      const e = Math.min(text.length, p + WINDOW_AFTER);
      if (start !== -1 && s <= end) {
        end = Math.max(end, e);
        continue;
      }
      if (start !== -1) cut = collect(rule, text, start, end, out) || cut;
      [start, end] = [s, e];
    }
    if (start !== -1) cut = collect(rule, text, start, end, out) || cut;
    if (cut) collect(rule, text, 0, text.length, out);
  }
  return dropOverlaps(out);
}

/**
 * Runs one rule over text[from, to) and adds its matches. Returns true when a match touches the window's
 * end and that isn't the end of the text, meaning the window may have cut it.
 */
function collect(rule: Rule, text: string, from: number, to: number, out: RawMatch[]): boolean {
  const part = from === 0 && to === text.length ? text : text.slice(from, to);
  rule.regex.lastIndex = 0;
  let cut = false;
  let m: RegExpExecArray | null;
  while ((m = rule.regex.exec(part)) !== null) {
    if (m[0].length === 0) {
      rule.regex.lastIndex++;
      continue;
    }
    // Windowed rules start with an optional prefix and no lookbehind, so a match cut at the window's start
    // still holds the same secret; only a cut at the end can lose part of it.
    if (to < text.length && m.index + m[0].length >= part.length) {
      cut = true;
      continue;
    }
    const secret = secretOf(m, rule);
    if (!secret || secret.length < 8) continue;
    if (rule.entropy !== undefined && entropy(secret) < rule.entropy) continue;
    const index = from + m.index + Math.max(0, m[0].indexOf(secret));
    if (allowedGlobally(secret) || allowedByRule(rule, secret, m[0], lineAround(text, index))) continue;
    if (rule.id === "generic-api-key" && DIGEST_BEFORE.test(text.slice(Math.max(0, index - 16), index))) continue;
    if (notASecret(rule.id, secret, text, index)) continue;
    if (out.some((o) => o.ruleId === rule.id && o.index === index)) continue;
    out.push({ ruleId: rule.id, secret, index, context: text.slice(Math.max(0, index - 150), index + secret.length + 150) });
  }
  return cut;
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
