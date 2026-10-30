import { readFileSync } from "node:fs";
import { EXTRA_RULES } from "./extra.js";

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
  const specs = [...file.rules, ...EXTRA_RULES];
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

  constructor(rules: readonly Rule[]) {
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
    this.table = table;
    this.out = out.map((set) => [...set]);
  }

  /** Indexes of rules worth running on this text. */
  candidates(text: string): Set<number> {
    const found = new Set<number>(this.always);
    const { table, out } = this;
    let state = 0;
    for (let i = 0; i < text.length; i++) {
      let c = text.charCodeAt(i);
      if (c >= 65 && c <= 90) c += 32; // ASCII lower-case
      if (c >= 128) {
        state = 0;
        continue;
      }
      state = table[state * 128 + c] as number;
      const hits = out[state] as number[];
      for (let k = 0; k < hits.length; k++) found.add(hits[k] as number);
    }
    return found;
  }
}

export const KEYWORDS = new KeywordIndex(RULESET.rules);
