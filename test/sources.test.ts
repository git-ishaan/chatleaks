import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { scan } from "../src/scan.js";
import { discover } from "../src/sources.js";
import { buildHome, cleanup } from "./helpers.js";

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

  it("reads zsh extended history timestamps", async () => {
    const h = buildHome();
    const r = await scan({ env: h.env, agents: ["shell"] });
    assert.equal(r.findings[0]?.lastSeen?.getTime(), 1760000100 * 1000);
  });
});
