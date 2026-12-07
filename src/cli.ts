import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, extname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { cardSentence, countsOf, renderCard } from "./card.js";
import { checkPrompt, guardStatus, installGuard, uninstallGuard } from "./guard.js";
import { entryFor, ignoredHashes, loadIgnored, saveIgnored } from "./ignore.js";
import { AGENT_NAMES, AGENTS, UserError, type Agent } from "./model.js";
import { applyRedaction, listBackups, planRedaction, restoreBackup } from "./redact.js";
import { renderTerminal, toCountsJson, toJson, type TerminalStyle } from "./report.js";
import { scan, type ScanResult } from "./scan.js";
import { envFromProcess, isAgent, sourcesFromPaths, type Env } from "./sources.js";
import { verifyFindings, type FetchLike, type VerifyCall } from "./verify.js";
import { loadSeen, newSince, notify, parseInterval, saveSeen } from "./watch.js";

const { version } = createRequire(import.meta.url)("../../package.json") as { version: string };

const HELP = `chatleaks ${version}
Find live secrets you pasted into AI chats. Everything runs on this machine.

Usage
  chatleaks [options]                 scan AI chat history and shell history
  chatleaks restore [backup]          undo a --redact (latest backup by default)
  chatleaks guard install|uninstall|status
                                      block prompts that contain secrets (Claude Code)
  chatleaks watch [--every 30m] [--once]
                                      re-check regularly and notify about new secrets
  chatleaks ignore <id>... | --list | --remove <id>...
                                      stop reporting values you checked (demo keys, fixtures)

Examples
  chatleaks                           what's in my history?
  chatleaks --verify                  which of them still work? (read-only calls)
  chatleaks --redact                  remove them from history (preview and backup first)
  chatleaks --card                    a shareable image with counts only

Scan
      --agents <list>     Only these: ${AGENTS.filter((a) => a !== "file").join(", ")}
      --path <path>       Scan this file or folder instead (repeatable), e.g. exported chats
      --details           List every place each secret appears
      --include-local     Also report local dev databases with default passwords
                          (postgres:postgres@localhost); hidden by default

Actions
      --verify            Check which secrets still work, with one read-only call to the issuer each
      --redact            Replace secrets in history files with [REDACTED:type:id] (backup first)
  -y, --yes               Don't ask before --redact (required without a terminal)
      --card              Write chatleaks-card.png and .svg (counts only)
  -o, --out <path>        Where --card writes (default chatleaks-card.png)
      --reveal <id>       Show one full value after confirming (never otherwise)

Output
      --json              Machine-readable report (values masked; schema/report.schema.json)
      --counts-only       Numbers only: no values, no paths (for team checklists)
  -q, --quiet             Only the findings table
      --plain             ASCII output, no color
      --no-color          No color (NO_COLOR is respected too)
  -h, --help              Show this help
  -v, --version           Show the version

Exit codes: 0 no secrets · 1 secrets found · 2 usage or runtime error
Docs: https://github.com/git-ishaan/chatleaks/blob/main/docs/guide.md`;

const OPTIONS = {
  agents: { type: "string" },
  path: { type: "string", multiple: true },
  details: { type: "boolean" },
  verify: { type: "boolean" },
  redact: { type: "boolean" },
  yes: { type: "boolean", short: "y" },
  card: { type: "boolean" },
  out: { type: "string", short: "o" },
  reveal: { type: "string" },
  json: { type: "boolean" },
  "counts-only": { type: "boolean" },
  quiet: { type: "boolean", short: "q" },
  plain: { type: "boolean" },
  "no-color": { type: "boolean" },
  "include-local": { type: "boolean" },
  list: { type: "boolean" },
  remove: { type: "boolean" },
  every: { type: "string" },
  once: { type: "boolean" },
  help: { type: "boolean", short: "h" },
  version: { type: "boolean", short: "v" },
} as const;

export interface CliIO {
  env: Env;
  stateDir: string;
  stdout(s: string): void;
  stderr(s: string): void;
  isTTY: boolean;
  noColor: boolean;
  readStdin(): string;
  confirm(question: string): Promise<boolean>;
  fetch?: FetchLike;
  processes?: () => string[];
  notify?: (title: string, body: string) => boolean;
  sleep?: (ms: number) => Promise<void>;
}

export async function main(argv: string[], io: CliIO = processIO()): Promise<number> {
  let args: ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>>;
  try {
    args = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (err) {
    io.stderr(`chatleaks: ${(err as Error).message}\nRun chatleaks --help for usage.\n`);
    return 2;
  }
  const o = args.values;
  const plain = o.plain === true;
  const style = makeStyle(!plain && !o["no-color"] && !io.noColor && io.isTTY);
  const print = (s: string) => io.stdout(`${plain ? toAscii(s) : s}\n`);
  const [command, sub, ...rest] = args.positionals;

  if (o.help) return print(HELP), 0;
  if (o.version) return print(version), 0;

  try {
    if (command === "guard") return await guard(sub, io, print);
    if (command === "restore") {
      if (rest.length > 0) throw new UserError("restore takes at most one backup name.");
      return restore(sub, io, print);
    }
    if (command === "watch") return await watch(o.every, o.once === true, io, print, parseAgents(o.agents));
    if ((o.list || o.remove) && command !== "ignore") throw new UserError("--list and --remove only apply to chatleaks ignore.");
    if (command === "ignore") return await ignore(args.positionals.slice(1), o, io, print);
    if (command !== undefined) throw new UserError(`Unknown command "${command}". Run chatleaks --help for usage.`);
    if (o.yes && !o.redact) throw new UserError("--yes only applies to --redact.");
    if (o.json && o["counts-only"]) throw new UserError("Use --json or --counts-only, not both.");

    const agents = parseAgents(o.agents);
    const files = o.path ? sourcesFromPaths(o.path) : undefined;
    if (o.path && files?.length === 0) throw new UserError(`Nothing to scan in ${o.path.join(", ")}: no text, JSON or SQLite files there.`);
    const progress = io.isTTY && !o.json && !o["counts-only"] && !o.quiet;
    if (progress) io.stderr(style.dim("finding chat history…\r"));
    const result = await scan({ env: io.env, agents, files, includeLocal: o["include-local"] === true, ignored: ignoredHashes(io.stateDir), onProgress: progress ? (d, t) => io.stderr(style.dim(`scanning ${d}/${t} files…\r`)) : undefined });
    if (progress) io.stderr(" ".repeat(40) + "\r");

    if (o.reveal !== undefined) return await reveal(o.reveal, result, io, print);

    let calls: VerifyCall[] = [];
    if (o.verify) calls = await verifyFindings(result.findings, io.fetch ? { fetch: io.fetch } : {});

    if (o.json) io.stdout(`${JSON.stringify(toJson(result, { version, verified: o.verify === true, calls }), null, 2)}\n`);
    else if (o["counts-only"]) io.stdout(`${JSON.stringify(toCountsJson(result, { version, verified: o.verify === true }), null, 2)}\n`);
    else print(o.quiet ? quietTable(result) : renderTerminal(result, { version, style, verified: o.verify === true, calls, details: o.details === true }));

    if (o.card) {
      const counts = countsOf(result.findings, o.verify === true);
      const card = await renderCard(counts);
      const target = o.out ?? "chatleaks-card.png";
      const stem = [".png", ".svg"].includes(extname(target).toLowerCase()) ? target.slice(0, -4) : target;
      if (dirname(stem) !== ".") mkdirSync(dirname(stem), { recursive: true });
      writeFileSync(`${stem}.png`, card.png);
      writeFileSync(`${stem}.svg`, card.svg);
      if (!o.json && !o["counts-only"]) print(`\n  wrote ${stem}.png · ${stem}.svg  (${cardSentence(counts)})`);
    }

    if (o.redact) return await redact(result, o.yes === true, io, print, style);
    return result.findings.length > 0 ? 1 : 0;
  } catch (err) {
    if (err instanceof UserError) {
      io.stderr(`chatleaks: ${err.message}\n`);
      return 2;
    }
    io.stderr(`chatleaks: unexpected error: ${(err as Error).stack ?? String(err)}\nPlease report this at https://github.com/git-ishaan/chatleaks/issues\n`);
    return 2;
  }
}

function parseAgents(list: string | undefined): Agent[] | undefined {
  if (list === undefined) return undefined;
  const names = list.split(",").map((s) => s.trim()).filter(Boolean);
  for (const n of names) if (!isAgent(n) || n === "file") throw new UserError(`Unknown agent "${n}". Use: ${AGENTS.filter((a) => a !== "file").join(", ")}.`);
  return names as Agent[];
}

function quietTable(r: ScanResult): string {
  return r.findings.map((f) => `${f.id}  ${f.type}  ${f.masked}  ${f.agents.map((a) => AGENT_NAMES[a]).join(", ")}  ${f.places.length} place${f.places.length === 1 ? "" : "s"}`).join("\n");
}

async function reveal(id: string, r: ScanResult, io: CliIO, print: (s: string) => void): Promise<number> {
  const f = r.findings.find((x) => x.id === id.toLowerCase());
  if (!f) throw new UserError(`No secret with id "${id}". Ids are in the first column of the report.`);
  if (!io.isTTY) throw new UserError("--reveal needs a terminal to confirm. It's never available in scripts.");
  if (!(await io.confirm(`Show the full ${f.type} ${f.masked} on screen? Anyone who can see your screen or terminal scrollback will see it. [y/N] `))) {
    print("  Not shown.");
    return 1;
  }
  print(`\n  ${f.secret}\n`);
  return 1;
}

async function redact(r: ScanResult, yes: boolean, io: CliIO, print: (s: string) => void, style: TerminalStyle): Promise<number> {
  const plans = planRedaction(r.findings);
  if (plans.length === 0) {
    print("\n  Nothing to redact.");
    return 0;
  }
  const replacements = plans.reduce((n, p) => n + p.findings.length, 0);
  print(`\n  ${style.bold("Redaction preview")}: ${plans.length} file${plans.length === 1 ? "" : "s"} will change`);
  for (const p of plans) print(`  ${p.source.path}\n    ${style.dim(`${p.findings.map((f) => `${f.type} ${f.masked} → [REDACTED:${f.ruleId}:${f.id}]`).join("\n    ")}`)}`);
  print(style.dim(`\n  Backups go to ${join(io.stateDir, "backups")}; undo any time with: chatleaks restore`));
  if (plans.some((p) => p.source.agent === "claude-code" || p.source.agent === "codex")) {
    print(style.dim("  Resuming an old Claude Code or Codex session shows the [REDACTED] marker instead of the value."));
  }
  let go = yes;
  if (!go) {
    if (!io.isTTY) throw new UserError("--redact needs confirmation, but there's no terminal to ask. Add --yes to apply without asking.");
    go = await io.confirm(`\n  Replace ${replacements} secret${replacements === 1 ? "" : "s"} in ${plans.length} file${plans.length === 1 ? "" : "s"}? [y/N] `);
  }
  if (!go) {
    print("  No changes made.");
    return 1;
  }
  const res = applyRedaction(plans, io.processes ? { stateDir: io.stateDir, processes: io.processes } : { stateDir: io.stateDir });
  for (const c of res.changed) print(`  ${style.green("redacted")} ${c.path} ${style.dim(`(${c.replacements})`)}`);
  for (const s of res.skipped) print(`  ${style.yellow("skipped")}  ${s.path}: ${s.reason}`);
  print(`  backup: ${res.backupDir}`);

  // Rescan the changed files to prove nothing is left.
  const changed = new Set(res.changed.map((c) => c.path));
  const again = await scan({ env: io.env, files: plans.filter((p) => changed.has(p.source.path)).map((p) => p.source) });
  const left = again.findings.filter((f) => r.findings.some((o) => o.secret === f.secret));
  print(left.length === 0 ? `  ${style.green("✓")} rescan: none of these secrets remain in the changed files` : `  ${style.red("!")} rescan: ${left.length} secret(s) still present`);
  print(style.dim("  Redacting removes the copy on disk; the AI provider already received it. Rotate live keys (chatleaks --verify)."));
  return left.length === 0 && res.skipped.length === 0 ? 0 : 1;
}

async function ignore(ids: string[], o: { list?: boolean; remove?: boolean; agents?: string; path?: string[] }, io: CliIO, print: (s: string) => void): Promise<number> {
  const entries = loadIgnored(io.stateDir);
  if (o.list) {
    if (ids.length > 0) throw new UserError("--list takes no ids.");
    if (entries.length === 0) print("  Nothing ignored.");
    for (const e of entries) print(`  ${e.id}  ${e.type.padEnd(22)} ${e.masked}  ${e.ignoredAt.slice(0, 10)}`);
    return 0;
  }
  if (ids.length === 0) throw new UserError("Give the id of each secret to ignore (first column of the report), or use --list.");
  const wanted = ids.map((id) => id.toLowerCase());
  if (o.remove) {
    const missing = wanted.filter((id) => !entries.some((e) => e.id === id));
    if (missing.length > 0) throw new UserError(`Not ignored: ${missing.join(", ")}. See chatleaks ignore --list.`);
    saveIgnored(io.stateDir, entries.filter((e) => !wanted.includes(e.id)));
    print(`  ${wanted.join(", ")} will be reported again.`);
    return 0;
  }
  // Ids are matched against a fresh scan so the stored hash is of the actual value.
  const files = o.path ? sourcesFromPaths(o.path) : undefined;
  const { findings } = await scan({ env: io.env, agents: parseAgents(o.agents), files, includeLocal: true });
  const missing = wanted.filter((id) => !findings.some((f) => f.id === id) && !entries.some((e) => e.id === id));
  if (missing.length > 0) throw new UserError(`No secret with id ${missing.join(", ")}. Ids are in the first column of the report (scanned with the same --path/--agents).`);
  for (const id of wanted) {
    const f = findings.find((x) => x.id === id);
    if (!f || entries.some((e) => e.hash === entryFor(f).hash)) continue;
    entries.push(entryFor(f));
    print(`  ignored ${f.id}  ${f.type} ${f.masked}`);
  }
  saveIgnored(io.stateDir, entries);
  print(`  Ignored values aren't reported, verified or redacted. Undo: chatleaks ignore --remove <id>`);
  return 0;
}

function restore(name: string | undefined, io: CliIO, print: (s: string) => void): number {
  const backups = listBackups(io.stateDir);
  if (name === undefined && backups.length > 1) print(`  ${backups.length} backups; restoring the latest (${backups[0]?.name}). Others: ${backups.slice(1).map((b) => b.name).join(", ")}`);
  const restored = restoreBackup(io.stateDir, name, io.processes ? { processes: io.processes } : {});
  print(`  restored ${restored.files.length} file${restored.files.length === 1 ? "" : "s"} from ${restored.name}`);
  return 0;
}

async function guard(sub: string | undefined, io: CliIO, print: (s: string) => void): Promise<number> {
  switch (sub) {
    case "install": {
      const r = installGuard(io.env.home, io.stateDir);
      print(r.changed ? `  installed: Claude Code will block prompts containing secrets (${r.settingsPath})` : `  already installed (${r.settingsPath})`);
      print("  Other agents (Codex, Cursor, Copilot, Gemini CLI, Windsurf, Aider) have no prompt hook chatleaks can use; run chatleaks watch instead.");
      return 0;
    }
    case "uninstall": {
      const r = uninstallGuard(io.env.home, io.stateDir);
      print(!r.changed ? "  not installed; nothing changed" : r.restoredExactly ? `  removed; ${r.settingsPath} is back to exactly how it was` : `  removed chatleaks' hook from ${r.settingsPath}; your other settings were kept`);
      return 0;
    }
    case "status": {
      const s = guardStatus(io.env.home);
      print(s.installed ? `  installed in ${s.settingsPath}` : "  not installed (chatleaks guard install)");
      return 0;
    }
    case "check": {
      // Runs inside Claude Code's UserPromptSubmit hook. Exit 2 blocks the prompt; anything unexpected lets it through.
      try {
        const verdict = checkPrompt(io.readStdin());
        if (!verdict.block) return 0;
        io.stderr(verdict.message);
        return 2;
      } catch {
        return 0;
      }
    }
    default:
      throw new UserError("Use: chatleaks guard install | uninstall | status");
  }
}

async function watch(every: string | undefined, once: boolean, io: CliIO, print: (s: string) => void, agents: Agent[] | undefined): Promise<number> {
  const interval = every === undefined ? 30 * 60_000 : parseInterval(every);
  if (interval === undefined) throw new UserError(`--every must be like 30m, 2h or 90s (at least 10s), got "${every}".`);
  const seen = loadSeen(io.stateDir);
  const sleep = io.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  for (;;) {
    const result = await scan({ env: io.env, agents, ignored: ignoredHashes(io.stateDir) });
    const fresh = newSince(result.findings, seen);
    saveSeen(io.stateDir, seen);
    const when = new Date().toLocaleTimeString();
    if (fresh.length > 0) {
      const body = `${fresh.length} new secret${fresh.length === 1 ? "" : "s"} in AI chat history. Run chatleaks to see ${fresh.length === 1 ? "it" : "them"}.`;
      print(`  ${when}  ${body}`);
      (io.notify ?? notify)("chatleaks", body);
    } else print(`  ${when}  no new secrets (${result.findings.length} known)`);
    if (once) return fresh.length > 0 ? 1 : 0;
    await sleep(interval);
  }
}

const ASCII: Record<string, string> = { "·": "-", "…": "...", "→": "->", "—": "-", "✓": "ok", "•": "*" };
const toAscii = (s: string) => s.replace(/[·…→—✓•]/g, (c) => ASCII[c] ?? c);

function makeStyle(color: boolean): TerminalStyle {
  const p = (code: string) => (s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  return { bold: p("1"), dim: p("2"), red: p("31"), green: p("32"), yellow: p("33") };
}

function processIO(): CliIO {
  const env = envFromProcess();
  return {
    env,
    stateDir: process.env.CHATLEAKS_STATE ?? join(env.home, ".chatleaks"),
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
    isTTY: process.stdout.isTTY === true && process.stdin.isTTY === true,
    noColor: Boolean(process.env.NO_COLOR),
    readStdin: () => {
      try {
        return readFileSync(0, "utf8");
      } catch {
        return "";
      }
    },
    confirm: async (q) => {
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      const answer = await rl.question(q);
      rl.close();
      return /^y(es)?$/i.test(answer.trim());
    },
  };
}
