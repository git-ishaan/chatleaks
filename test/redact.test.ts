import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { applyRedaction, listBackups, marker, planRedaction, redactText, restoreBackup } from "../src/redact.js";
import { scan } from "../src/scan.js";
import { buildHome, cleanup } from "./helpers.js";

after(cleanup);
const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const noApps = () => [] as string[];

/** Every file under a folder, with its bytes. */
function snapshot(dir: string): Map<string, string> {
  const out = new Map<string, string>();
  const go = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) {
        if (e.name !== ".chatleaks") go(p);
      } else out.set(p, readFileSync(p).toString("base64"));
    }
  };
  go(dir);
  return out;
}

describe("--redact (F6, A8)", () => {
  it("backs up, rewrites every format, keeps JSON valid, and a rescan finds nothing", async () => {
    const h = buildHome();
    const before = await scan({ env: h.env });
    const plans = planRedaction(before.findings);
    assert.equal(plans.length, 9, "every file with a secret");
    const res = applyRedaction(plans, { stateDir: h.stateDir, processes: noApps });
    assert.deepEqual(res.skipped, []);
    assert.equal(res.changed.length, 9);

    const after = await scan({ env: h.env });
    assert.deepEqual(after.findings.map((f) => f.type), [], "nothing left anywhere");

    // JSON and JSONL stay parseable; the marker says what was there.
    const jsonl = readFileSync(join(h.home, ".claude", "projects", "-Users-me-code-shop", "11111111-aaaa.jsonl"), "utf8");
    for (const line of jsonl.trim().split("\n")) JSON.parse(line);
    const aws = before.findings.find((f) => f.secret === h.secrets.aws);
    assert.ok(aws && jsonl.includes(marker(aws)));
    JSON.parse(readFileSync(join(h.home, ".claude.json"), "utf8"));
    JSON.parse(readFileSync(join(h.cwd, ".mcp.json"), "utf8"));

    // The Cursor value stays a BLOB so Cursor can still read it.
    const db = new DatabaseSync(h.cursorDb, { readOnly: true });
    const row = db.prepare("SELECT typeof(value) AS t, CAST(value AS TEXT) AS v FROM cursorDiskKV").get() as { t: string; v: string };
    db.close();
    assert.equal(row.t, "blob");
    assert.match(row.v, /\[REDACTED:database-url:[0-9a-f]{6}\]/);
    JSON.parse(row.v);

    // Backups are private to the user and have a manifest without secret values.
    const [backup] = listBackups(h.stateDir);
    assert.ok(backup);
    if (process.platform !== "win32") assert.equal(statSync(backup.dir).mode & 0o777, 0o700);
    const manifest = readFileSync(join(backup.dir, "manifest.json"), "utf8");
    for (const v of Object.values(h.secrets)) assert.ok(!manifest.includes(v), "manifest has no secrets");
  });

  it("restore puts every file back byte for byte (A9)", async () => {
    const h = buildHome();
    const original = snapshot(h.home);
    applyRedaction(planRedaction((await scan({ env: h.env })).findings), { stateDir: h.stateDir, processes: noApps });
    assert.notDeepEqual(snapshot(h.home), original);
    restoreBackup(h.stateDir, undefined, { processes: noApps });
    assert.deepEqual(snapshot(h.home), original);
  });

  it("refuses to touch a SQLite file while another program holds its lock (A10)", async () => {
    const h = buildHome();
    const { findings } = await scan({ env: h.env, agents: ["cursor"] });
    const holder = new DatabaseSync(h.cursorDb);
    holder.exec("BEGIN EXCLUSIVE");
    try {
      const res = applyRedaction(planRedaction(findings), { stateDir: h.stateDir, processes: noApps });
      assert.equal(res.changed.length, 0);
      assert.match(res.skipped[0]?.reason ?? "", /locked by another program/);
    } finally {
      holder.exec("ROLLBACK");
      holder.close();
    }
    assert.equal((await scan({ env: h.env, agents: ["cursor"] })).findings.length, 1, "untouched");
  });

  it("refuses while the owning app is running", async () => {
    const h = buildHome();
    const { findings } = await scan({ env: h.env, agents: ["cursor"] });
    const cursor = () => ["/Applications/Cursor.app/Contents/MacOS/Cursor", "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Renderer).app/Contents/MacOS/Cursor Helper (Renderer)"];
    // The file is inside the (fake) user folder the app runs for: refuse.
    const res = applyRedaction(planRedaction(findings), { stateDir: h.stateDir, processes: cursor, appHome: h.home });
    assert.match(res.skipped[0]?.reason ?? "", /Cursor is running/);
    // The same app can't own a copy somewhere else, so that one goes ahead (the lock check still guards it).
    const elsewhere = applyRedaction(planRedaction(findings), { stateDir: h.stateDir, processes: cursor, appHome: join(h.home, "someone-else") });
    assert.equal(elsewhere.changed.length, 1);
  });

  it("handles secrets written with unusual JSON escapes", () => {
    const secret = "ghp_" + "Ab9".repeat(12);
    const escaped = JSON.stringify({ text: `token ${secret}` }).replace("ghp_", "\\u0067hp_");
    const finding = { id: "abc123", ruleId: "github-pat", type: "GitHub token", secret, masked: "ghp_…", agents: [], places: [] };
    const out = redactText({ agent: "claude-code", path: "x.jsonl", format: "jsonl" }, `${escaped}\n`, [finding]);
    assert.ok(!JSON.parse(out.text.trim()).text.includes(secret));
    assert.match(out.text, /\[REDACTED:github-pat:abc123\]/);
  });

  it("redacts plain text and pretty-printed JSON without changing anything else", () => {
    const secret = "ghp_" + "Zx8".repeat(12);
    const finding = { id: "abc123", ruleId: "github-pat", type: "GitHub token", secret, masked: "ghp_…", agents: [], places: [] };
    const text = redactText({ agent: "aider", path: "h.md", format: "text" }, `#### use ${secret} please\nnext line\n`, [finding]);
    assert.equal(text.text, "#### use [REDACTED:github-pat:abc123] please\nnext line\n");
    const pretty = `{\n  "env": {\n    "TOKEN": "${secret}"\n  }\n}\n`;
    const json = redactText({ agent: "mcp-config", path: "m.json", format: "json" }, pretty, [finding]);
    assert.equal(json.text, pretty.replace(secret, "[REDACTED:github-pat:abc123]"), "formatting kept");
  });
});
