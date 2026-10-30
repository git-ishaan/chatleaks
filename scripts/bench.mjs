// Generates a fake home folder with N MB of realistic Claude Code transcripts and times a full scan.
//   npm run bench            (256 MB)
//   npm run bench -- 1024    (1 GB, the PRD target: under 15 s)
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scan } from "../dist/src/scan.js";
import { fakeSecrets } from "../dist/test/helpers.js";

const mb = Number(process.argv[2] ?? 256);
// Optional second argument: number of worker threads (0 = main thread only).
const workers = process.argv[3] === undefined ? undefined : Number(process.argv[3]);
const home = mkdtempSync(join(tmpdir(), "chatleaks-bench-"));
const dir = join(home, ".claude", "projects", "-bench");
mkdirSync(dir, { recursive: true });

const prose = "Can you look at why the checkout flow fails when the cart has more than ten items? The total looks right but the request to the payment API times out after a while. ";
const code = "export async function total(items) {\n  let sum = 0;\n  for (const item of items) sum += item.cents * item.qty;\n  const res = await fetch(`${API}/quote`, { method: 'POST', body: JSON.stringify({ sum }) });\n  if (!res.ok) throw new Error(`quote failed: ${res.status}`);\n  return (await res.json()).total;\n}\n";
const file = "import { describe, it } from 'node:test';\nimport assert from 'node:assert/strict';\n".repeat(20);
// The AWS secret key is only recognisable next to its variable name, so it isn't seeded on its own.
const { awsSecret: _contextOnly, ...standalone } = fakeSecrets(7);
const secrets = Object.values(standalone);

const target = mb * 1024 * 1024;
let written = 0;
let n = 0;
let fileIndex = 0;
while (written < target) {
  const lines = [];
  let size = 0;
  while (size < 8 * 1024 * 1024 && written + size < target) {
    const leak = n % 5000 === 0 ? ` my key is ${secrets[(n / 5000) % secrets.length]}` : "";
    const record = n % 3 === 0
      ? { type: "user", timestamp: new Date(1760000000000 + n * 1000).toISOString(), sessionId: "s", message: { role: "user", content: prose + leak } }
      : n % 3 === 1
        ? { type: "assistant", timestamp: new Date(1760000000000 + n * 1000).toISOString(), message: { role: "assistant", content: [{ type: "text", text: `Here's the fix:\n\n\`\`\`js\n${code}\`\`\`` }] } }
        : { type: "user", message: { role: "user", content: [{ type: "tool_result", content: file }] } };
    const line = JSON.stringify(record);
    lines.push(line);
    size += line.length + 1;
    n++;
  }
  writeFileSync(join(dir, `session-${fileIndex++}.jsonl`), `${lines.join("\n")}\n`);
  written += size;
}

const env = { home, platform: process.platform, appData: join(home, "AppData"), xdgConfig: join(home, ".config"), cwd: home, codexHome: join(home, ".codex") };
const started = performance.now();
const result = await scan({ env, agents: ["claude-code"], ...(workers === undefined ? {} : { workers }) });
const seconds = (performance.now() - started) / 1000;
rmSync(home, { recursive: true, force: true });
console.log(`${(result.bytes / 1024 / 1024).toFixed(0)} MB in ${fileIndex} files · ${n.toLocaleString()} records · ${seconds.toFixed(1)} s · ${(result.bytes / 1024 / 1024 / seconds).toFixed(0)} MB/s · ${result.findings.length} distinct secrets found (${secrets.length} seeded)`);
