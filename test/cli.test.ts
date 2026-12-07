import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import { main, type CliIO } from "../src/cli.js";
import type { FetchLike } from "../src/verify.js";
import { buildHome, cleanup, fakeSecrets, tempDir } from "./helpers.js";

after(cleanup);

const okFetch: FetchLike = async (url) => ({ status: url.includes("openai") ? 401 : 200, text: async () => (url.includes("slack") ? '{"ok":true}' : "") });

function io(h: ReturnType<typeof buildHome>, opts: { tty?: boolean; answer?: boolean; stdin?: string } = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const notes: string[] = [];
  const value: CliIO = {
    env: h.env,
    stateDir: h.stateDir,
    stdout: (s) => out.push(s),
    stderr: (s) => err.push(s),
    isTTY: opts.tty ?? false,
    noColor: true,
    readStdin: () => opts.stdin ?? "",
    confirm: async () => opts.answer ?? false,
    fetch: okFetch,
    processes: () => [],
    notify: (_t, body) => (notes.push(body), true),
    sleep: async () => {},
  };
  return { io: value, out: () => out.join(""), err: () => err.join(""), notes };
}

describe("chatleaks CLI", () => {
  it("scans with zero config and prints the report (A1)", async () => {
    const h = buildHome();
    const t = io(h);
    assert.equal(await main([], t.io), 1);
    assert.match(t.out(), /^chatleaks v\d+\.\d+\.\d+ · scanning AI chat history on this machine \(nothing leaves it\)/);
    assert.match(t.out(), /Sources found +Claude Code \(1 session\) · Codex \(1 session\) · Cursor \(1 workspace\)/);
    assert.match(t.out(), /8 secrets found in 11 places/);
    assert.match(t.out(), /ID +TYPE +VALUE +AGENT +LAST SEEN +PLACES +STATUS/);
    assert.match(t.out(), /Next: {2}chatleaks --verify/);
  });

  it("never prints, logs or writes a full secret value (A3)", async () => {
    const h = buildHome();
    const outputs: string[] = [];
    for (const args of [[], ["--details"], ["--json"], ["--counts-only"], ["--verify"], ["--verify", "--json"], ["--quiet"], ["--card", "-o", join(h.home, "out", "card.png")]]) {
      const t = io(h);
      await main(args, t.io);
      outputs.push(t.out(), t.err());
    }
    outputs.push(readFileSync(join(h.home, "out", "card.svg"), "utf8"));
    const all = outputs.join("\n");
    for (const [name, value] of Object.entries(h.secrets)) assert.ok(!all.includes(value), `${name} leaked into output`);
    // Not even long prefixes.
    for (const value of Object.values(h.secrets)) assert.ok(!all.includes(value.slice(0, 12)), "only 4 characters are ever shown");
  });

  it("hides local dev databases with default passwords unless --include-local", async () => {
    const h = buildHome();
    const notes = join(tempDir(), "notes.md");
    const local = ["postgres", "://postgres:postgres@localhost:5432/shop_dev"].join("");
    const realLocal = ["postgres", "://shop:", fakeSecrets(5).stripe.slice(-14), "@127.0.0.1:5432/shop"].join("");
    writeFileSync(notes, `dev db ${local}\nand ${realLocal}\n`);
    const t = io(h);
    assert.equal(await main(["--path", notes], t.io), 1);
    assert.match(t.out(), /1 secret found/);
    assert.match(t.out(), /Not shown +1 local dev database with default passwords \(--include-local\)/);
    const all = io(h);
    await main(["--path", notes, "--include-local", "--json"], all.io);
    assert.equal(JSON.parse(all.out()).findings.length, 2);
  });

  it("ignore hides a reviewed value until --remove, matched by its full hash", async () => {
    const h = buildHome();
    const first = io(h);
    await main(["--json"], first.io);
    const [target, ...others] = JSON.parse(first.out()).findings as { id: string }[];
    const add = io(h);
    assert.equal(await main(["ignore", (target as { id: string }).id], add.io), 0);
    assert.match(add.out(), /ignored [0-9a-f]{6}/);
    const after = io(h);
    await main(["--json"], after.io);
    const report = JSON.parse(after.out());
    assert.equal(report.findings.length, others.length);
    assert.deepEqual(report.hidden, { localDev: 0, ignored: 1 });
    const list = io(h);
    await main(["ignore", "--list"], list.io);
    assert.match(list.out(), new RegExp((target as { id: string }).id));
    assert.equal(await main(["ignore", "--remove", (target as { id: string }).id], io(h).io), 0);
    const back = io(h);
    await main(["--json"], back.io);
    assert.equal(JSON.parse(back.out()).findings.length, others.length + 1);
    const bad = io(h);
    assert.equal(await main(["ignore", "abcdef"], bad.io), 2);
    assert.match(bad.err(), /No secret with id abcdef/);
  });

  it("--json matches the published schema (A4)", async () => {
    const h = buildHome();
    const schema = JSON.parse(readFileSync(fileURLToPath(new URL("../../schema/report.schema.json", import.meta.url)), "utf8"));
    const validate = new Ajv2020({ allErrors: true, validateFormats: false }).compile(schema);
    for (const args of [["--json"], ["--json", "--verify"]]) {
      const t = io(h);
      await main(args, t.io);
      const report = JSON.parse(t.out());
      assert.ok(validate(report), JSON.stringify(validate.errors));
    }
  });

  it("--card writes a PNG and SVG with counts only (A5)", async () => {
    const h = buildHome();
    const t = io(h);
    await main(["--card", "--verify", "-o", join(h.home, "c.png")], t.io);
    const png = readFileSync(join(h.home, "c.png"));
    assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [1200, 630]);
    const svg = readFileSync(join(h.home, "c.svg"), "utf8");
    assert.match(svg, /<title id="chatleaks-title">8 secrets · 6 still live · 6 agents<\/title>/);
    // The card's text layer: title and description hold only numbers and agent names.
    const text = [...svg.matchAll(/<(title|desc)[^>]*>([^<]*)</g)].map((m) => m[2]).join(" ");
    // No path separators, file names, the project folder ("shop") or secret prefixes.
    assert.doesNotMatch(text, /[\\/]|\.jsonl?|shop|AKIA|ghp_|sk[-_]/i);
    assert.match(t.out(), /wrote .*c\.png · .*c\.svg {2}\(8 secrets · 6 still live · 6 agents\)/);
  });

  it("exit codes: 1 with findings, 0 without, 2 on errors (A6)", async () => {
    assert.equal(await main([], io(buildHome()).io), 1);
    const clean = io(buildHome());
    const nothing = tempDir();
    clean.io.env = { home: nothing, platform: "darwin", appData: join(nothing, "AppData"), xdgConfig: join(nothing, ".config"), cwd: nothing, codexHome: join(nothing, ".codex") };
    assert.equal(await main([], clean.io), 0);
    assert.match(clean.out(), /No secrets found/);
    for (const args of [["--nope"], ["--agents", "vim"], ["frobnicate"], ["--yes"], ["--json", "--counts-only"], ["watch", "--every", "soon"], ["guard"]]) {
      const t = io(buildHome());
      assert.equal(await main(args, t.io), 2, args.join(" "));
      assert.match(t.err(), /^chatleaks: /);
    }
  });

  it("--counts-only has numbers and no paths or values (F11)", async () => {
    const h = buildHome();
    const t = io(h);
    await main(["--counts-only"], t.io);
    const counts = JSON.parse(t.out());
    assert.equal(counts.secrets, 8);
    assert.equal(counts.live, null);
    assert.equal(counts.byAgent["claude-code"], 4);
    assert.doesNotMatch(t.out(), /[\\/]|\.json|…/);
  });

  it("--verify lists every call made and where to rotate live keys", async () => {
    const t = io(buildHome());
    await main(["--verify"], t.io);
    assert.match(t.out(), /Checked with read-only calls \(6\)/);
    assert.match(t.out(), /GET https:\/\/api\.github\.com\/user → 200 {2}LIVE/);
    assert.match(t.out(), /GET https:\/\/api\.openai\.com\/v1\/models → 401 {2}DEAD/);
    assert.match(t.out(), /Rotate these now[\s\S]*https:\/\/github\.com\/settings\/tokens/);
  });

  it("--reveal shows one value only after confirming in a terminal", async () => {
    const h = buildHome();
    const ghId = (await (async () => {
      const t = io(h);
      await main(["--json"], t.io);
      return JSON.parse(t.out()).findings.find((f: { type: string }) => f.type === "GitHub token").id as string;
    })());
    const script = io(h);
    assert.equal(await main(["--reveal", ghId], script.io), 2, "no terminal, no reveal");
    const no = io(h, { tty: true, answer: false });
    await main(["--reveal", ghId], no.io);
    assert.ok(!no.out().includes(h.secrets.github));
    const yes = io(h, { tty: true, answer: true });
    await main(["--reveal", ghId], yes.io);
    assert.ok(yes.out().includes(h.secrets.github));
  });

  it("--redact previews, asks, applies, and proves nothing is left; restore undoes it", async () => {
    const h = buildHome();
    const no = io(h, { tty: true, answer: false });
    assert.equal(await main(["--redact"], no.io), 1);
    assert.match(no.out(), /Redaction preview: 9 files will change/);
    assert.match(no.out(), /No changes made/);
    assert.equal(await main([], io(h).io), 1, "still there");

    const noTty = io(h);
    assert.equal(await main(["--redact"], noTty.io), 2);
    assert.match(noTty.err(), /Add --yes/);

    const yes = io(h);
    assert.equal(await main(["--redact", "--yes"], yes.io), 0);
    assert.match(yes.out(), /✓ rescan: none of these secrets remain in the changed files/);
    assert.match(yes.out(), /Rotate live keys/);
    assert.equal(await main([], io(h).io), 0, "clean now");

    const restore = io(h);
    assert.equal(await main(["restore"], restore.io), 0);
    assert.match(restore.out(), /restored 9 files from /);
    assert.equal(await main([], io(h).io), 1, "back as it was");
  });

  it("guard check blocks a secret through the hook interface (exit 2)", async () => {
    const h = buildHome();
    const blocked = io(h, { stdin: JSON.stringify({ hook_event_name: "UserPromptSubmit", prompt: `key ${fakeSecrets().aws}` }) });
    assert.equal(await main(["guard", "check"], blocked.io), 2);
    assert.match(blocked.err(), /chatleaks blocked this prompt/);
    assert.equal(await main(["guard", "check"], io(h, { stdin: '{"prompt":"hello"}' }).io), 0);
    assert.equal(await main(["guard", "check"], io(h, { stdin: "garbage{" }).io), 0, "never blocks on its own errors");
  });

  it("guard install and uninstall through the CLI", async () => {
    const h = buildHome();
    const t = io(h);
    await main(["guard", "install"], t.io);
    assert.match(t.out(), /installed: Claude Code will block prompts containing secrets/);
    const s = io(h);
    await main(["guard", "status"], s.io);
    assert.match(s.out(), /installed in /);
    const u = io(h);
    await main(["guard", "uninstall"], u.io);
    assert.match(u.out(), /back to exactly how it was/);
    assert.ok(!existsSync(join(h.home, ".claude", "settings.json")));
  });

  it("watch --once notifies about new secrets only (F10)", async () => {
    const h = buildHome();
    const first = io(h);
    assert.equal(await main(["watch", "--once"], first.io), 1);
    assert.deepEqual(first.notes, ["8 new secrets in AI chat history. Run chatleaks to see them."]);
    const second = io(h);
    assert.equal(await main(["watch", "--once"], second.io), 0);
    assert.deepEqual(second.notes, []);
    assert.match(second.out(), /no new secrets \(8 known\)/);
    const seen = readFileSync(join(h.stateDir, "watch-seen.json"), "utf8");
    for (const v of Object.values(h.secrets)) assert.ok(!seen.includes(v), "state file holds ids, not values");
  });

  it("--path scans exported chats and folders", async () => {
    const h = buildHome();
    const t = io(h);
    assert.equal(await main(["--path", h.cwd], t.io), 1);
    assert.match(t.out(), /2 secrets found in 2 places/);
    assert.match(t.out(), /GitHub token .* Other files/);
  });
});
