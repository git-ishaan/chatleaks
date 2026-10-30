import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { scanText } from "./detect.js";
import { mask, typeName } from "./findings.js";
import { UserError } from "./model.js";

export const GUARD_COMMAND = "chatleaks guard check";

interface GuardRecord {
  settingsPath: string;
  /** Exact bytes before install, or null if the file didn't exist. */
  before: string | null;
  /** Hash of the file right after install, to know whether the user edited it since. */
  afterHash: string;
  installedAt: string;
}

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const recordPath = (stateDir: string) => join(stateDir, "guard.json");
export const claudeSettingsPath = (home: string) => join(home, ".claude", "settings.json");

type HookEntry = { matcher?: string; hooks: { type: string; command: string; timeout?: number }[] };
type Settings = { hooks?: Record<string, HookEntry[]>; [k: string]: unknown };

const isOurs = (e: HookEntry) => e.hooks?.some((h) => h.command?.includes(GUARD_COMMAND));

function readSettings(path: string): { text: string | null; json: Settings } {
  if (!existsSync(path)) return { text: null, json: {} };
  const text = readFileSync(path, "utf8");
  try {
    const json = JSON.parse(text) as unknown;
    if (!json || typeof json !== "object" || Array.isArray(json)) throw new Error("not an object");
    return { text, json: json as Settings };
  } catch {
    throw new UserError(`${path} isn't valid JSON, so chatleaks won't touch it. Fix it and try again.`);
  }
}

export function guardStatus(home: string): { installed: boolean; settingsPath: string } {
  const path = claudeSettingsPath(home);
  const { json } = existsSync(path) ? readSettings(path) : { json: {} as Settings };
  return { installed: (json.hooks?.UserPromptSubmit ?? []).some(isOurs), settingsPath: path };
}

/** Adds a UserPromptSubmit hook to ~/.claude/settings.json. Safe to run twice. */
export function installGuard(home: string, stateDir: string, now = new Date()): { changed: boolean; settingsPath: string } {
  const path = claudeSettingsPath(home);
  const { text, json } = readSettings(path);
  const list = json.hooks?.UserPromptSubmit ?? [];
  if (list.some(isOurs)) return { changed: false, settingsPath: path };
  const next: Settings = { ...json, hooks: { ...(json.hooks ?? {}), UserPromptSubmit: [...list, { hooks: [{ type: "command", command: GUARD_COMMAND, timeout: 10 }] }] } };
  const out = `${JSON.stringify(next, null, 2)}\n`;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, out);
  mkdirSync(stateDir, { recursive: true });
  const record: GuardRecord = { settingsPath: path, before: text, afterHash: sha(out), installedAt: now.toISOString() };
  writeFileSync(recordPath(stateDir), `${JSON.stringify(record, null, 2)}\n`);
  return { changed: true, settingsPath: path };
}

/**
 * Removes the hook. If settings.json is exactly as install left it, the original bytes are restored
 * (or the file removed, if install created it). Otherwise only chatleaks' entry is removed.
 */
export function uninstallGuard(home: string, stateDir: string): { changed: boolean; settingsPath: string; restoredExactly: boolean } {
  const path = claudeSettingsPath(home);
  const record = existsSync(recordPath(stateDir)) ? (JSON.parse(readFileSync(recordPath(stateDir), "utf8")) as GuardRecord) : undefined;
  if (!existsSync(path)) {
    if (record) rmSync(recordPath(stateDir));
    return { changed: false, settingsPath: path, restoredExactly: false };
  }
  const current = readFileSync(path, "utf8");
  if (record && record.settingsPath === path && sha(current) === record.afterHash) {
    if (record.before === null) rmSync(path);
    else writeFileSync(path, record.before);
    rmSync(recordPath(stateDir));
    return { changed: true, settingsPath: path, restoredExactly: true };
  }
  const { json } = readSettings(path);
  const list = json.hooks?.UserPromptSubmit;
  if (!list?.some(isOurs)) {
    if (record) rmSync(recordPath(stateDir));
    return { changed: false, settingsPath: path, restoredExactly: false };
  }
  const kept = list.filter((e) => !isOurs(e));
  const hooks = { ...(json.hooks ?? {}) };
  if (kept.length > 0) hooks.UserPromptSubmit = kept;
  else delete hooks.UserPromptSubmit;
  const next: Settings = { ...json };
  if (Object.keys(hooks).length > 0) next.hooks = hooks;
  else delete next.hooks;
  writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`);
  if (record) rmSync(recordPath(stateDir));
  return { changed: true, settingsPath: path, restoredExactly: false };
}

/**
 * The hook itself. Reads Claude Code's UserPromptSubmit event from stdin. Exit code 2 blocks the
 * prompt and shows the message to the user; the secret itself is never echoed.
 */
export function checkPrompt(stdin: string): { block: boolean; message: string } {
  let prompt = "";
  try {
    const event = JSON.parse(stdin || "{}") as { prompt?: unknown };
    prompt = typeof event.prompt === "string" ? event.prompt : "";
  } catch {
    prompt = stdin;
  }
  const found = scanText(prompt);
  if (found.length === 0) return { block: false, message: "" };
  const kinds = [...new Set(found.map((m) => `${typeName(m.ruleId)} (${mask(m.secret)})`))];
  return {
    block: true,
    message:
      `chatleaks blocked this prompt: it contains ${kinds.length === 1 ? "a secret" : `${kinds.length} secrets`}: ${kinds.join(", ")}.\n` +
      "Remove it and refer to it by name instead (for example an environment variable). If it was ever sent, rotate it.\n",
  };
}
