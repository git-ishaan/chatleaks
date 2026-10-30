import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, relative } from "node:path";
import { UserError, type Finding, type SourceFile } from "./model.js";
import { openSqlite } from "./sqlite.js";

/** `[REDACTED:aws-access-token:3f2a1c]`: says what was there without revealing it. */
export const marker = (f: Pick<Finding, "ruleId" | "id">) => `[REDACTED:${f.ruleId}:${f.id}]`;

export interface FilePlan {
  source: SourceFile;
  /** Findings present in this file. */
  findings: Finding[];
}

/** Which files would change and which secrets each holds. Nothing is written. */
export function planRedaction(findings: Finding[]): FilePlan[] {
  const byPath = new Map<string, FilePlan>();
  for (const f of findings) {
    for (const p of f.places) {
      const plan = byPath.get(p.path) ?? { source: { agent: p.agent, path: p.path, format: p.format }, findings: [] };
      if (!plan.findings.includes(f)) plan.findings.push(f);
      byPath.set(p.path, plan);
    }
  }
  return [...byPath.values()].sort((a, b) => a.source.path.localeCompare(b.source.path));
}

/** The ways a value can appear in a file's bytes: as is, JSON-escaped, and with "/" escaped. */
function spellings(secret: string): string[] {
  const json = JSON.stringify(secret).slice(1, -1);
  return [...new Set([secret, json, json.replace(/\//g, "\\/")])].sort((a, b) => b.length - a.length);
}

function replaceAll(text: string, findings: Finding[]): { text: string; count: number } {
  let count = 0;
  let out = text;
  for (const f of findings) {
    for (const s of spellings(f.secret)) {
      const parts = out.split(s);
      count += parts.length - 1;
      out = parts.join(marker(f));
    }
  }
  return { text: out, count };
}

/** Replaces secrets inside every string of a parsed JSON value. */
function redactJsonValue(value: unknown, findings: Finding[]): unknown {
  if (typeof value === "string") return replaceAll(value, findings).text;
  if (Array.isArray(value)) return value.map((v) => redactJsonValue(v, findings));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactJsonValue(v, findings)]));
  return value;
}

/** Returns the redacted file contents, or throws if the result wouldn't parse the way the original did. */
export function redactText(source: SourceFile, text: string, findings: Finding[]): { text: string; count: number } {
  const result = replaceAll(text, findings);
  if (source.format === "jsonl") {
    const before = text.split("\n");
    const after = result.text.split("\n");
    const fixed = after.map((line, i) => {
      const orig = before[i] ?? "";
      if (!parses(orig)) return line;
      if (parses(line) && !findings.some((f) => JSON.stringify(JSON.parse(line)).includes(f.secret))) return line;
      // A secret written with unusual escapes (\u00xx): rewrite this one line from its parsed value.
      const value = redactJsonValue(JSON.parse(orig), findings);
      result.count++;
      return JSON.stringify(value);
    });
    for (let i = 0; i < before.length; i++) {
      if (parses(before[i] ?? "") && !parses(fixed[i] ?? "")) throw new UserError(`Redacting ${source.path} would break line ${i + 1}; the file was left unchanged.`);
    }
    return { text: fixed.join("\n"), count: result.count };
  }
  if (source.format === "json" && parses(text)) {
    if (parses(result.text) && !findings.some((f) => JSON.stringify(JSON.parse(result.text)).includes(f.secret))) return result;
    return { text: `${JSON.stringify(redactJsonValue(JSON.parse(text), findings), null, 2)}\n`, count: result.count + 1 };
  }
  return result;
}

const parses = (s: string) => {
  if (s.trim() === "") return false;
  try {
    JSON.parse(s);
    return true;
  } catch {
    return false;
  }
};

/** Process names that own SQLite chat databases. Redaction refuses while they run. */
const OWNERS: Record<string, RegExp> = { cursor: /(^|[\\/])cursor( helper.*)?(\.exe)?$/i, windsurf: /(^|[\\/])windsurf( helper.*)?(\.exe)?$/i };

/**
 * The running app that may own this file. Only files inside the real user folder can belong to the
 * running app; a copy elsewhere (an export, a test folder) can't, and is protected by the lock check.
 */
export function runningOwner(source: SourceFile, processes: () => string[] = listProcesses, appHome: string = homedir()): string | undefined {
  const re = OWNERS[source.agent];
  if (!re || !isInside(source.path, appHome)) return undefined;
  return processes().find((p) => re.test(p.trim()));
}

function isInside(path: string, dir: string): boolean {
  const real = (p: string) => {
    try {
      return realpathSync.native(p);
    } catch {
      return p;
    }
  };
  const rel = relative(real(dir), real(path));
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

function listProcesses(): string[] {
  try {
    if (process.platform === "win32") {
      return execFileSync("tasklist", ["/fo", "csv", "/nh"], { encoding: "utf8" }).split("\n").map((l) => l.split(",")[0]?.replace(/"/g, "") ?? "");
    }
    return execFileSync("ps", ["-axo", "comm="], { encoding: "utf8" }).split("\n");
  } catch {
    return [];
  }
}

export interface BackupFile {
  original: string;
  backup: string;
  sha256: string;
}

export interface RedactionResult {
  backupDir: string;
  changed: { path: string; replacements: number }[];
  skipped: { path: string; reason: string }[];
}

const stamp = (d: Date) => d.toISOString().replace(/[:.]/g, "-");

/**
 * Backs up, then rewrites every planned file. Each file is handled on its own: a file that can't be
 * changed safely is skipped and reported, the others still go ahead.
 */
export function applyRedaction(plans: FilePlan[], opts: { stateDir: string; now?: Date; processes?: () => string[]; appHome?: string }): RedactionResult {
  const backupDir = join(opts.stateDir, "backups", stamp(opts.now ?? new Date()));
  // Backups hold the original secrets (that's what makes restore possible): readable by this user only.
  mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  chmodSync(join(opts.stateDir, "backups"), 0o700);
  chmodSync(backupDir, 0o700);
  const manifest: BackupFile[] = [];
  const result: RedactionResult = { backupDir, changed: [], skipped: [] };

  plans.forEach((plan, i) => {
    const path = plan.source.path;
    try {
      if (plan.source.format === "sqlite") {
        const owner = runningOwner(plan.source, opts.processes, opts.appHome);
        if (owner) throw new UserError(`${basename(owner)} is running. Quit it first; it keeps this database open and would overwrite the change.`);
      }
      const copies = [path, `${path}-wal`, `${path}-shm`].filter((p) => existsSync(p));
      for (const [j, p] of copies.entries()) {
        const backup = join(backupDir, `${i}-${j}-${basename(p)}`);
        copyFileSync(p, backup);
        chmodSync(backup, 0o600);
        manifest.push({ original: p, backup, sha256: createHash("sha256").update(readFileSync(p)).digest("hex") });
      }
      const count = plan.source.format === "sqlite" ? redactSqlite(path, plan.findings) : redactFile(plan);
      result.changed.push({ path, replacements: count });
    } catch (err) {
      result.skipped.push({ path, reason: (err as Error).message });
    }
  });
  writeFileSync(join(backupDir, "manifest.json"), `${JSON.stringify({ created: (opts.now ?? new Date()).toISOString(), files: manifest }, null, 2)}\n`);
  return result;
}

function redactFile(plan: FilePlan): number {
  const original = readFileSync(plan.source.path, "utf8");
  const { text, count } = redactText(plan.source, original, plan.findings);
  writeFileSync(plan.source.path, text);
  return count;
}

function redactSqlite(path: string, findings: Finding[]): number {
  const db = openSqlite(path, { readOnly: false });
  try {
    try {
      db.lockExclusive();
    } catch {
      throw new UserError("The database is locked by another program (probably the editor). Quit it and run --redact again.");
    }
    let count = 0;
    for (const at of [...db.textValues()]) {
      const { text, count: n } = replaceAll(at.value, findings);
      if (n === 0) continue;
      // Only rewrite values whose bytes survive a UTF-8 round trip, so nothing else in the value changes.
      const raw = db.rawBytes(at);
      if (!raw || !raw.equals(Buffer.from(at.value, "utf8"))) continue;
      db.update(at, text);
      count += n;
    }
    db.commit();
    return count;
  } finally {
    db.close();
  }
}

export interface BackupInfo {
  name: string;
  dir: string;
  created: string;
  files: BackupFile[];
}

export function listBackups(stateDir: string): BackupInfo[] {
  const root = join(stateDir, "backups");
  if (!existsSync(root)) return [];
  return readdirSync(root)
    .filter((n) => existsSync(join(root, n, "manifest.json")))
    .map((name) => {
      const m = JSON.parse(readFileSync(join(root, name, "manifest.json"), "utf8")) as { created: string; files: BackupFile[] };
      return { name, dir: join(root, name), created: m.created, files: m.files };
    })
    .sort((a, b) => b.name.localeCompare(a.name));
}

/** Copies every backed-up file back, byte for byte. */
export function restoreBackup(stateDir: string, name: string | undefined, opts: { processes?: () => string[]; appHome?: string } = {}): BackupInfo {
  const backups = listBackups(stateDir);
  const chosen = name === undefined ? backups[0] : backups.find((b) => b.name === name || b.name.startsWith(name));
  if (!chosen) {
    throw new UserError(
      backups.length === 0 ? "No backups yet. chatleaks makes one every time --redact changes files." : `No backup "${name}". Available: ${backups.map((b) => b.name).join(", ")}.`,
    );
  }
  for (const f of chosen.files) {
    const agent = /\.vscdb(-wal|-shm)?$/.test(f.original) ? (/[\\/]Windsurf[\\/]/i.test(f.original) ? "windsurf" : "cursor") : undefined;
    if (agent) {
      const owner = runningOwner({ agent, path: f.original, format: "sqlite" }, opts.processes, opts.appHome);
      if (owner) throw new UserError(`${basename(owner)} is running. Quit it before restoring its database.`);
    }
  }
  for (const f of chosen.files) copyFileSync(f.backup, f.original);
  // A SQLite journal created after the backup holds only later changes; SQLite would replay it over the
  // restored file. The owning app isn't running (checked above), so it's safe to drop.
  const restored = new Set(chosen.files.map((f) => f.original));
  for (const f of chosen.files) {
    if (!/\.vscdb$|\.sqlite$|\.db$/.test(f.original)) continue;
    for (const extra of [`${f.original}-wal`, `${f.original}-shm`]) if (!restored.has(extra) && existsSync(extra)) rmSync(extra);
  }
  return chosen;
}
