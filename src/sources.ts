import { existsSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { AGENTS, type Agent, type Format, type SourceFile } from "./model.js";

/** Where to look. Everything comes from here so tests can point discovery at a fake home folder. */
export interface Env {
  home: string;
  platform: NodeJS.Platform;
  /** Windows %APPDATA% (Roaming). */
  appData: string;
  /** Linux $XDG_CONFIG_HOME (default ~/.config). */
  xdgConfig: string;
  cwd: string;
  codexHome: string;
  histFile?: string | undefined;
}

export function envFromProcess(): Env {
  const home = process.env.CHATLEAKS_HOME ?? process.env.HOME ?? process.env.USERPROFILE ?? "";
  return {
    home,
    platform: process.platform,
    appData: process.env.APPDATA ?? join(home, "AppData", "Roaming"),
    xdgConfig: process.env.XDG_CONFIG_HOME ?? join(home, ".config"),
    cwd: process.cwd(),
    codexHome: process.env.CODEX_HOME ?? join(home, ".codex"),
    histFile: process.env.HISTFILE,
  };
}

/** Per-OS folder where VS Code–style editors keep user data ("Code", "Cursor", "Windsurf"). */
function editorUserDir(env: Env, app: string): string {
  if (env.platform === "darwin") return join(env.home, "Library", "Application Support", app, "User");
  if (env.platform === "win32") return join(env.appData, app, "User");
  return join(env.xdgConfig, app, "User");
}

/**
 * Files that store an app's own login on purpose (OAuth tokens, API keys the tool itself uses).
 * They're credential stores, not leaks, so they're never reported.
 */
const CREDENTIAL_STORES = new Set([".credentials.json", "auth.json", "oauth_creds.json", "google_accounts.json", "credentials.json", "mcp-oauth-tokens.json"]);

const SKIP_DIRS = new Set(["node_modules", ".git", "cache", "Cache", "CachedData", "GPUCache", "Code Cache", "logs", "blob_storage", "Crashpad"]);

/** Recursive file listing with a filter, bounded depth, and no symlink following. */
function walk(dir: string, accept: (path: string) => boolean, maxDepth = 8): string[] {
  const out: string[] = [];
  const go = (d: string, depth: number) => {
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) {
        if (depth < maxDepth && !SKIP_DIRS.has(e.name)) go(p, depth + 1);
      } else if (e.isFile() && !CREDENTIAL_STORES.has(e.name) && accept(p)) out.push(p);
    }
  };
  go(dir, 0);
  return out;
}

const formatOf = (p: string): Format => (p.endsWith(".jsonl") ? "jsonl" : p.endsWith(".json") ? "json" : p.endsWith(".vscdb") || p.endsWith(".sqlite") || p.endsWith(".db") ? "sqlite" : "text");
const isFile = (p: string) => {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
};
const file = (agent: Agent, path: string, format: Format = formatOf(path)): SourceFile => ({ agent, path, format });

export interface Discovery {
  files: SourceFile[];
  /** Per agent: what was found, or why nothing was ("not installed"). */
  summary: Map<Agent, { files: number; note: string }>;
}

/** Finds every supported history and config file on this machine. Reads nothing but folder listings. */
export function discover(env: Env, only?: readonly Agent[]): Discovery {
  const want = (a: Agent) => only === undefined || only.includes(a);
  const files: SourceFile[] = [];
  const summary = new Map<Agent, { files: number; note: string }>();
  const add = (agent: Agent, found: SourceFile[], missing: string) => {
    if (!want(agent)) return;
    const unique = found.filter((f, i) => found.findIndex((g) => g.path === f.path) === i);
    files.push(...unique);
    summary.set(agent, { files: unique.length, note: unique.length > 0 ? describe(agent, unique) : missing });
  };
  const jsonish = (p: string) => /\.jsonl?$/.test(p);

  // Claude Code: session transcripts, plus config files that can hold MCP server secrets.
  const claudeDir = join(env.home, ".claude");
  add(
    "claude-code",
    [
      ...walk(join(claudeDir, "projects"), (p) => p.endsWith(".jsonl")).map((p) => file("claude-code", p)),
      ...[join(env.home, ".claude.json"), join(claudeDir, "settings.json"), join(claudeDir, "settings.local.json")].filter(isFile).map((p) => file("claude-code", p, "json")),
    ],
    existsSync(claudeDir) ? "no sessions yet" : "not installed",
  );

  // Codex CLI: rollouts in sessions/ (and archived_sessions/), prompt history, config with MCP env.
  add(
    "codex",
    [
      ...walk(join(env.codexHome, "sessions"), (p) => p.endsWith(".jsonl")).map((p) => file("codex", p)),
      ...walk(join(env.codexHome, "archived_sessions"), (p) => p.endsWith(".jsonl")).map((p) => file("codex", p)),
      ...[join(env.codexHome, "history.jsonl")].filter(isFile).map((p) => file("codex", p)),
      ...[join(env.codexHome, "config.toml")].filter(isFile).map((p) => file("codex", p, "text")),
    ],
    existsSync(env.codexHome) ? "no sessions yet" : "not installed",
  );

  // Cursor: chat and composer state lives in SQLite state.vscdb files.
  const cursorUser = editorUserDir(env, "Cursor");
  add(
    "cursor",
    [
      ...walk(join(cursorUser, "workspaceStorage"), (p) => basename(p) === "state.vscdb", 2).map((p) => file("cursor", p, "sqlite")),
      ...[join(cursorUser, "globalStorage", "state.vscdb")].filter(isFile).map((p) => file("cursor", p, "sqlite")),
    ],
    existsSync(dirname(cursorUser)) ? "no chat history found" : "not installed",
  );

  // Copilot Chat in VS Code (stable and Insiders): chatSessions/*.json(l) and the extension's own storage.
  const copilot: SourceFile[] = [];
  for (const app of ["Code", "Code - Insiders"]) {
    const user = editorUserDir(env, app);
    copilot.push(
      ...walk(join(user, "workspaceStorage"), (p) => jsonish(p) && /[\\/](chatSessions|chatEditingSessions|GitHub\.copilot-chat)[\\/]/.test(p), 5).map((p) => file("copilot", p)),
      ...walk(join(user, "globalStorage"), (p) => jsonish(p) && /[\\/](emptyWindowChatSessions|github\.copilot-chat)[\\/]/i.test(p), 4).map((p) => file("copilot", p)),
    );
  }
  add("copilot", copilot, existsSync(dirname(editorUserDir(env, "Code"))) ? "no chat history found" : "not installed");

  // Gemini CLI: per-project chats and logs under ~/.gemini/tmp.
  const gemini = join(env.home, ".gemini");
  add("gemini", walk(join(gemini, "tmp"), jsonish, 4).map((p) => file("gemini", p)), existsSync(gemini) ? "no chats yet" : "not installed");

  // Windsurf: Codeium keeps text and JSON state under ~/.codeium/windsurf.
  const windsurf = join(env.home, ".codeium", "windsurf");
  add("windsurf", walk(windsurf, (p) => /\.(jsonl?|md|txt)$/.test(p) && !p.endsWith("mcp_config.json"), 5).map((p) => file("windsurf", p)), existsSync(windsurf) ? "no history found" : "not installed");

  // Aider: history files inside project folders.
  add("aider", findAiderFiles(env).map((p) => file("aider", p, "text")), "no .aider history files found");

  // MCP configs: secrets often sit in "env" blocks.
  const mcp = [
    join(env.cwd, ".mcp.json"),
    join(env.home, ".cursor", "mcp.json"),
    join(env.home, ".codeium", "windsurf", "mcp_config.json"),
    join(env.home, ".gemini", "settings.json"),
    join(editorUserDir(env, "Code"), "mcp.json"),
    env.platform === "darwin"
      ? join(env.home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
      : env.platform === "win32"
        ? join(env.appData, "Claude", "claude_desktop_config.json")
        : join(env.xdgConfig, "Claude", "claude_desktop_config.json"),
  ].filter(isFile);
  add("mcp-config", mcp.map((p) => file("mcp-config", p, "json")), "no MCP config files found");

  // Shell history.
  const shells = [
    env.histFile,
    join(env.home, ".zsh_history"),
    join(env.home, ".bash_history"),
    join(env.home, ".local", "share", "fish", "fish_history"),
    env.platform === "win32" ? join(env.appData, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt") : join(env.home, ".local", "share", "powershell", "PSReadLine", "ConsoleHost_history.txt"),
  ].filter((p): p is string => typeof p === "string" && isFile(p));
  add("shell", shells.map((p) => file("shell", p, "text")), "no shell history found");

  return { files, summary };
}

function describe(agent: Agent, found: SourceFile[]): string {
  const n = found.length;
  if (agent === "claude-code" || agent === "codex") {
    const sessions = found.filter((f) => f.format === "jsonl" && /[\\/](projects|sessions|archived_sessions)[\\/]/.test(f.path)).length;
    return `${sessions} session${sessions === 1 ? "" : "s"}`;
  }
  if (agent === "cursor") return `${n} workspace${n === 1 ? "" : "s"}`;
  if (agent === "shell") return found.map((f) => basename(f.path).replace(/^\./, "").replace(/_history$/, "")).join(", ");
  return `${n} file${n === 1 ? "" : "s"}`;
}

const AIDER_NAMES = new Set([".aider.chat.history.md", ".aider.input.history"]);
const HOME_SKIP = new Set(["Library", "AppData", "Applications", "Pictures", "Music", "Movies", "Videos", "Downloads", "node_modules", "go", "snap"]);

/** The current folder and its parents, then project folders under home (bounded depth and time). */
function findAiderFiles(env: Env): string[] {
  const found = new Set<string>();
  for (let d = env.cwd; ; d = dirname(d)) {
    for (const n of AIDER_NAMES) if (isFile(join(d, n))) found.add(join(d, n));
    if (dirname(d) === d) break;
  }
  const deadline = Date.now() + 1500;
  const go = (d: string, depth: number) => {
    if (depth > 4 || Date.now() > deadline) return;
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.isFile() && AIDER_NAMES.has(e.name)) found.add(join(d, e.name));
      else if (e.isDirectory() && !e.name.startsWith(".") && !HOME_SKIP.has(e.name)) go(join(d, e.name), depth + 1);
    }
  };
  go(env.home, 0);
  return [...found];
}

export const isAgent = (s: string): s is Agent => (AGENTS as readonly string[]).includes(s);

/** Files given with --path: a file is read by its extension; a folder is searched for text, JSON and SQLite files. */
export function sourcesFromPaths(paths: string[]): SourceFile[] {
  const out: SourceFile[] = [];
  for (const p of paths) {
    if (isFile(p)) out.push(file("file", p));
    else if (existsSync(p)) out.push(...walk(p, (f) => /\.(jsonl?|md|txt|log|vscdb|sqlite|db|toml|ya?ml|env)$/i.test(f) || /history$/i.test(f)).map((f) => file("file", f)));
  }
  return out;
}
