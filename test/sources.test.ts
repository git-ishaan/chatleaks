import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { scan } from "../src/scan.js";
import { discover } from "../src/sources.js";
import { buildHome, cleanup, cursorLoginToken } from "./helpers.js";

after(cleanup);

describe("discovery (F1)", () => {
  for (const platform of ["darwin", "linux", "win32"] as const) {
    it(`finds every agent's files in the ${platform} layout`, () => {
      const h = buildHome(platform);
      const d = discover(h.env);
      const agents = [...new Set(d.files.map((f) => f.agent))].sort();
      assert.deepEqual(agents, ["aider", "claude-code", "codex", "copilot", "cursor", "gemini", "mcp-config", "shell"]);
      assert.equal(d.summary.get("windsurf")?.note, "not installed");
      assert.equal(d.files.find((f) => f.agent === "cursor")?.format, "sqlite");
    });
  }

  it("never reads credential stores that tools use for their own login", () => {
    const h = buildHome();
    const paths = discover(h.env).files.map((f) => f.path);
    for (const store of [".credentials.json", "auth.json", "oauth_creds.json"]) assert.ok(!paths.some((p) => p.endsWith(store)), `${store} was scanned`);
  });

  it("skips Cursor's own login token (cursorAuth/*) inside state.vscdb", async () => {
    const h = buildHome();
    const { findings } = await scan({ env: h.env, agents: ["cursor"] });
    assert.ok(findings.length > 0, "the chat secret in the same database is still found");
    assert.ok(!findings.some((f) => cursorLoginToken.includes(f.secret)), "cursorAuth value was reported");
  });

  it("limits discovery to --agents", () => {
    const h = buildHome();
    const d = discover(h.env, ["shell", "codex"]);
    assert.deepEqual([...new Set(d.files.map((f) => f.agent))].sort(), ["codex", "shell"]);
  });
});

describe("scan", () => {
  it("finds each seeded secret once, merged across places and agents, with dates", async () => {
    const h = buildHome();
    const r = await scan({ env: h.env });
    const byValue = new Map(r.findings.map((f) => [f.secret, f]));
    for (const [name, value] of Object.entries(h.secrets)) assert.ok(byValue.has(value), `missing ${name}`);
    assert.equal(r.findings.length, Object.keys(h.secrets).length, "the credential-store copies don't add findings");
    const github = byValue.get(h.secrets.github);
    assert.deepEqual(github?.agents.sort(), ["claude-code", "mcp-config"]);
    assert.equal(github?.places.length, 2);
    const aws = byValue.get(h.secrets.aws);
    assert.equal(aws?.pairedSecret, h.secrets.awsSecret, "AWS key paired with its secret for verification");
    assert.equal(byValue.get(h.secrets.openai)?.lastSeen?.toISOString().slice(0, 10), "2026-10-20");
    assert.equal(r.errors.length, 0);
  });

  it("gives the same findings with worker threads as on the main thread", async () => {
    const h = buildHome();
    const summary = (r: Awaited<ReturnType<typeof scan>>) => r.findings.map((f) => `${f.id}:${f.places.length}:${f.agents.join("+")}:${f.lastSeen?.toISOString()}`).sort();
    const here = await scan({ env: h.env, workers: 0 });
    const parallel = await scan({ env: h.env, workers: 3 });
    assert.deepEqual(summary(parallel), summary(here));
    assert.equal(parallel.errors.length, 0);
  });

  it("reads JSONL correctly across 1 MB block boundaries, long lines, multi-byte text and CRLF", async () => {
    const h = buildHome();
    const { github, stripe, openai } = h.secrets;
    const path = join(h.home, "big.jsonl");
    // Line 1 is long enough that line 2 starts just before the 1 MB boundary, so its secret straddles it.
    const pad1 = "ü".repeat(Math.floor((1024 * 1024 - 120) / 2)); // 2-byte characters, so a split lands mid-character
    const lines = [
      JSON.stringify({ type: "user", text: pad1 }),
      JSON.stringify({ type: "user", timestamp: "2026-10-03T00:00:00Z", text: `token ${github} 🎉` }),
      JSON.stringify({ type: "user", text: `${"x".repeat(1_500_000)} sk ${stripe} end` }), // longer than a block
      JSON.stringify({ type: "user", text: `last ${openai}` }), // no trailing newline
    ];
    writeFileSync(path, lines.join("\r\n"));
    const r = await scan({ env: h.env, files: [{ agent: "file", path, format: "jsonl" }], workers: 0 });
    const where = (v: string) => r.findings.find((f) => f.secret === v)?.places[0]?.locator;
    assert.equal(where(github), `${path}:2`);
    assert.equal(where(stripe), `${path}:3`);
    assert.equal(where(openai), `${path}:4`);
    assert.equal(r.findings.find((f) => f.secret === github)?.lastSeen?.toISOString(), "2026-10-03T00:00:00.000Z");
    assert.equal(r.findings.length, 3);
  });

  it("reads zsh extended history timestamps", async () => {
    const h = buildHome();
    const r = await scan({ env: h.env, agents: ["shell"] });
    assert.equal(r.findings[0]?.lastSeen?.getTime(), 1760000100 * 1000);
  });
});
