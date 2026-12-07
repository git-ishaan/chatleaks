import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { Env } from "../src/sources.js";

const created: string[] = [];
export function cleanup(): void {
  for (const d of created.splice(0)) rmSync(d, { recursive: true, force: true });
}
export function tempDir(prefix = "chatleaks-test-"): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  created.push(d);
  return d;
}

/**
 * Fake secrets, built at runtime from a seeded generator so the repository never contains a string
 * that looks like a real credential (and push protection never trips). Same seed, same values.
 */
export function fakeSecrets(seed = 42) {
  let s = seed;
  const rnd = () => (s = (s * 1103515245 + 12345) % 2147483648) / 2147483648;
  const pick = (chars: string, n: number) => Array.from({ length: n }, () => chars[Math.floor(rnd() * chars.length)]).join("");
  const UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const AN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const join = (...parts: string[]) => parts.join("");
  return {
    aws: join("AK", "IA", pick(UP, 16)),
    awsSecret: pick(`${AN}/+`, 40),
    github: join("gh", "p_", pick(AN, 36)),
    openai: join("sk", "-proj-", pick(`${AN}_-`, 58), "T3Blbk", "FJ", pick(`${AN}_-`, 58)),
    anthropic: join("sk", "-ant-api03-", pick(`${AN}_-`, 93), "AA"),
    stripe: join("sk", "_li", "ve_", pick(AN, 24)),
    slack: join("xo", "xb-", pick("0123456789", 12), "-", pick("0123456789", 12), "-", pick(AN, 24)),
    database: join("postgres", "://app:", pick(AN, 14), "@db.internal.acme.io:5432/prod"),
  };
}
export type FakeSecrets = ReturnType<typeof fakeSecrets>;

/** Stored under Cursor's cursorAuth/ key in the fake home; must never be reported. */
export const cursorLoginToken = `token ${fakeSecrets(99).stripe}`;

function write(path: string, text: string | Buffer): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

const iso = (day: number) => new Date(Date.UTC(2026, 9, day, 10, 0, 0)).toISOString();

/**
 * A home folder with one file per supported agent, in the formats observed on real machines
 * (docs/sources.md), each holding fake secrets. Also a credential store that must NOT be reported.
 */
export function buildHome(platform: NodeJS.Platform = "darwin", secrets = fakeSecrets()) {
  const home = tempDir();
  const cwd = join(home, "code", "shop");
  const userDir = (app: string) =>
    platform === "darwin" ? join(home, "Library", "Application Support", app, "User") : platform === "win32" ? join(home, "AppData", "Roaming", app, "User") : join(home, ".config", app, "User");

  // Claude Code: JSONL transcript lines with type/message/timestamp.
  write(
    join(home, ".claude", "projects", "-Users-me-code-shop", "11111111-aaaa.jsonl"),
    [
      { type: "summary", summary: "debugging deploy" },
      { type: "user", timestamp: iso(2), sessionId: "s1", cwd, message: { role: "user", content: `deploy fails, here's my env:\nAWS_ACCESS_KEY_ID=${secrets.aws}\nAWS_SECRET_ACCESS_KEY=${secrets.awsSecret}` } },
      { type: "assistant", timestamp: iso(2), sessionId: "s1", message: { role: "assistant", content: [{ type: "text", text: "Don't paste keys. Let's check IAM." }] } },
      { type: "user", timestamp: iso(5), sessionId: "s1", message: { role: "user", content: `token is ${secrets.github}` } },
    ]
      .map((l) => JSON.stringify(l))
      .join("\n") + "\n",
  );
  // ~/.claude.json with an MCP server env block.
  write(join(home, ".claude.json"), JSON.stringify({ mcpServers: { stripe: { command: "npx", args: ["stripe-mcp"], env: { STRIPE_SECRET_KEY: secrets.stripe } } } }, null, 2));
  // Claude Code's own login: a credential store, never reported.
  write(join(home, ".claude", ".credentials.json"), JSON.stringify({ claudeAiOauth: { accessToken: secrets.anthropic } }));

  // Codex: rollout JSONL with payloads, plus history.jsonl, plus auth.json (credential store).
  write(
    join(home, ".codex", "sessions", "2026", "10", "20", "rollout-2026-10-20T10-00-00-abc.jsonl"),
    [
      { timestamp: iso(20), type: "session_meta", payload: { id: "abc", cwd } },
      { timestamp: iso(20), type: "response_item", payload: { type: "message", role: "user", content: [{ type: "input_text", text: `use OPENAI_API_KEY=${secrets.openai}` }] } },
    ]
      .map((l) => JSON.stringify(l))
      .join("\n") + "\n",
  );
  write(join(home, ".codex", "history.jsonl"), `${JSON.stringify({ session_id: "abc", ts: 1760954400, text: "connect to the db" })}\n`);
  write(join(home, ".codex", "auth.json"), JSON.stringify({ OPENAI_API_KEY: secrets.openai }));

  // Cursor: SQLite state.vscdb, ItemTable/cursorDiskKV with JSON values stored as BLOBs.
  const dbPath = join(userDir("Cursor"), "globalStorage", "state.vscdb");
  mkdirSync(dirname(dbPath), { recursive: true });
  const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
  const db = new DatabaseSync(dbPath);
  db.exec("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB); CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)");
  db.prepare("INSERT INTO ItemTable VALUES (?, ?)").run("workbench.panel.aichat.view", Buffer.from(JSON.stringify({ hidden: false })));
  // Cursor's own login token: a credential store inside the same database, never reported.
  db.prepare("INSERT INTO ItemTable VALUES (?, ?)").run("cursorAuth/accessToken", cursorLoginToken);
  db.prepare("INSERT INTO cursorDiskKV VALUES (?, ?)").run("bubbleId:1:2", Buffer.from(JSON.stringify({ type: 1, text: `my db is ${secrets.database} please fix the migration` })));
  db.close();

  // Copilot Chat in VS Code: chatSessions/*.jsonl.
  write(join(userDir("Code"), "workspaceStorage", "ff1c7085", "chatSessions", "0c23e3d5.jsonl"), `${JSON.stringify({ requests: [{ message: { text: `slack bot ${secrets.slack} won't post` }, timestamp: Date.UTC(2026, 9, 12) }] })}\n`);

  // Gemini CLI: tmp/<hash>/chats/session-*.json with messages.
  write(join(home, ".gemini", "tmp", "c22cc8a9", "chats", "session-2026-10-16.json"), JSON.stringify({ sessionId: "g1", messages: [{ type: "user", content: `key: ${secrets.anthropic}`, timestamp: iso(16) }] }, null, 2));
  write(join(home, ".gemini", "oauth_creds.json"), JSON.stringify({ access_token: secrets.github }));

  // Aider: Markdown chat history in the project folder.
  write(join(cwd, ".aider.chat.history.md"), `# aider chat started at 2026-10-01\n\n#### why does stripe reject ${secrets.stripe}\n`);

  // MCP config in the project.
  write(join(cwd, ".mcp.json"), JSON.stringify({ mcpServers: { github: { env: { GITHUB_TOKEN: secrets.github } } } }, null, 2));

  // zsh history in extended format.
  write(join(home, ".zsh_history"), `: 1760000000:0;ls\n: 1760000100:0;export AWS_ACCESS_KEY_ID=${secrets.aws}\n: 1760000200:0;git status\n`);

  const env: Env = {
    home,
    platform,
    appData: join(home, "AppData", "Roaming"),
    xdgConfig: join(home, ".config"),
    cwd,
    codexHome: join(home, ".codex"),
  };
  return { home, cwd, env, secrets, cursorDb: dbPath, stateDir: join(home, ".chatleaks") };
}
