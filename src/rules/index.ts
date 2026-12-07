import { readFileSync } from "node:fs";
import { EXTRA_RULES, RULE_OVERRIDES } from "./extra.js";

interface Pattern {
  source: string;
  flags: string;
}

interface RuleAllowlist {
  target: "secret" | "match" | "line";
  condition: "OR" | "AND";
  regexes: Pattern[];
  stopwords: string[];
}

export interface RuleSpec {
  id: string;
  description: string;
  regex: Pattern;
  entropy?: number;
  secretGroup?: number;
  keywords: string[];
  allowlists: RuleAllowlist[];
}

interface RuleFile {
  source: string;
  rules: RuleSpec[];
  allowlist: { regexes: Pattern[]; stopwords: string[] };
}

export interface Rule {
  id: string;
  description: string;
  regex: RegExp;
  entropy?: number;
  secretGroup?: number;
  keywords: string[];
  allowlists: { target: RuleAllowlist["target"]; condition: RuleAllowlist["condition"]; regexes: RegExp[]; stopwords: string[] }[];
}

const toRegExp = (p: Pattern, global = false) => new RegExp(p.source, `${p.flags}${global ? "g" : ""}`);

function load(): { rules: Rule[]; allowRegexes: RegExp[]; stopwords: string[]; source: string } {
  const file = JSON.parse(readFileSync(new URL("./gitleaks.json", import.meta.url), "utf8")) as RuleFile;
  const specs = [...file.rules.map((r) => ({ ...r, ...RULE_OVERRIDES[r.id] })), ...EXTRA_RULES];
  const rules = specs.map((r) => ({
    id: r.id,
    description: r.description,
    regex: toRegExp(r.regex, true),
    ...(r.entropy !== undefined ? { entropy: r.entropy } : {}),
    ...(r.secretGroup !== undefined ? { secretGroup: r.secretGroup } : {}),
    keywords: r.keywords,
    allowlists: r.allowlists.map((a) => ({ target: a.target, condition: a.condition, regexes: a.regexes.map((p) => toRegExp(p)), stopwords: a.stopwords })),
  }));
  return { rules, allowRegexes: file.allowlist.regexes.map((p) => toRegExp(p)), stopwords: file.allowlist.stopwords, source: file.source };
}

export const RULESET = load();

/**
 * Aho-Corasick automaton over every rule keyword, so one pass over the text tells which rules can
 * possibly match. Rules without keywords always run. Keywords are ASCII, so transitions live in a flat
 * table indexed by state × 128 and the scan folds case itself instead of lowercasing the whole text.
 */
export class KeywordIndex {
  private readonly table: Int32Array;
  private readonly out: number[][];
  private readonly always: number[] = [];
  /** Rules run only around their keyword hits instead of over the whole text. */
  readonly windowed: Uint8Array;

  constructor(rules: readonly Rule[], windowedIds: readonly string[] = []) {
    this.windowed = new Uint8Array(rules.length);
    rules.forEach((r, i) => {
      if (windowedIds.includes(r.id)) this.windowed[i] = 1;
    });
    const next: Map<number, number>[] = [new Map()];
    const out: Set<number>[] = [new Set()];
    rules.forEach((rule, ri) => {
      if (rule.keywords.length === 0) this.always.push(ri);
      for (const kw of rule.keywords) {
        let state = 0;
        for (let i = 0; i < kw.length; i++) {
          const c = kw.charCodeAt(i);
          if (c >= 128) break; // non-ASCII keywords can't be matched by this table; the rule still runs via others
          let to = (next[state] as Map<number, number>).get(c);
          if (to === undefined) {
            to = next.length;
            next.push(new Map());
            out.push(new Set());
            (next[state] as Map<number, number>).set(c, to);
          }
          state = to;
        }
        (out[state] as Set<number>).add(ri);
      }
    });
    // Breadth-first: fail links, then a complete transition table (missing edges follow the fail link).
    const fail = new Int32Array(next.length);
    const table = new Int32Array(next.length * 128);
    const order: number[] = [];
    for (let c = 0; c < 128; c++) {
      const to = (next[0] as Map<number, number>).get(c) ?? 0;
      table[c] = to;
      if (to !== 0) order.push(to);
    }
    for (let qi = 0; qi < order.length; qi++) {
      const s = order[qi] as number;
      for (const r of out[fail[s] as number] as Set<number>) (out[s] as Set<number>).add(r);
      for (let c = 0; c < 128; c++) {
        const to = (next[s] as Map<number, number>).get(c);
        if (to === undefined) table[s * 128 + c] = table[(fail[s] as number) * 128 + c] as number;
        else {
          fail[to] = table[(fail[s] as number) * 128 + c] as number;
          table[s * 128 + c] = to;
          order.push(to);
        }
      }
    }
    this.out = out.map((set) => [...set]);
    // Encode each entry as the next state's row offset (state × 128); a state that completes a keyword
    // is stored as −offset − 1. Upper-case ASCII letters share their lower-case transitions.
    const encoded = new Int32Array(table.length);
    for (let i = 0; i < table.length; i++) {
      const to = table[i] as number;
      encoded[i] = (this.out[to] as number[]).length > 0 ? -(to * 128) - 1 : to * 128;
    }
    for (let st = 0; st < next.length; st++) for (let c = 65; c <= 90; c++) encoded[st * 128 + c] = encoded[st * 128 + c + 32] as number;
    this.table = encoded;
  }

  /**
   * Rules worth running on this text, and for windowed rules the offsets where their keywords end
   * (at most 256 per rule; beyond that the rule runs on the whole text).
   */
  candidates(text: string): { rules: number[]; windows: Map<number, number[]> } {
    const { table, out, windowed } = this;
    const seen = new Uint8Array(windowed.length);
    const rules: number[] = [];
    const windows = new Map<number, number[]>();
    for (const r of this.always) {
      seen[r] = 1;
      rules.push(r);
    }
    let row = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c >= 128) {
        row = 0;
        continue;
      }
      const v = table[row + c] as number;
      if (v >= 0) {
        row = v;
        continue;
      }
      row = -v - 1;
      for (const r of out[row >> 7] as number[]) {
        if (seen[r] === 0) {
          seen[r] = 1;
          rules.push(r);
        }
        if (windowed[r] === 1) {
          let w = windows.get(r);
          if (!w) windows.set(r, (w = []));
          if (w.length <= 256) w.push(i + 1);
        }
      }
    }
    for (const [r, w] of windows) if (w.length > 256) windows.delete(r);
    return { rules, windows };
  }
}

/**
 * gitleaks' "<keyword> = <value>" rules (generic-api-key and about 100 vendor rules) all start with this
 * optional prefix, so they only need to run near their keywords. Over a whole 1 MB tool output each one
 * costs seconds.
 */
export const KEYWORD_VALUE_PREFIX = "[\\w.-]{0,50}?(?:";
export const KEYWORDS = new KeywordIndex(
  RULESET.rules,
  RULESET.rules.filter((r) => r.regex.source.startsWith(KEYWORD_VALUE_PREFIX)).map((r) => r.id),
);
