import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { entropy, scanText } from "../src/detect.js";
import { mask, typeName } from "../src/findings.js";
import { KEYWORDS, KeywordIndex, RULESET } from "../src/rules/index.js";
import { fakeSecrets } from "./helpers.js";

const root = fileURLToPath(new URL("../../", import.meta.url));

describe("rules", () => {
  it("ships the converted gitleaks rules plus chatleaks' own (150+)", () => {
    assert.ok(RULESET.rules.length >= 220, `${RULESET.rules.length} rules`);
    assert.match(RULESET.source, /gitleaks.*MIT/);
    for (const id of ["aws-access-token", "aws-secret-access-key", "github-pat", "openai-api-key", "anthropic-api-key", "stripe-access-token", "slack-bot-token", "private-key", "generic-api-key", "database-url"]) {
      assert.ok(RULESET.rules.some((r) => r.id === id), `missing ${id}`);
    }
  });

  it("keyword index selects exactly the rules whose keywords appear", () => {
    const aws = RULESET.rules.findIndex((r) => r.id === "aws-access-token");
    const github = RULESET.rules.findIndex((r) => r.id === "github-pat");
    const picked = KEYWORDS.candidates("export AKIA-something and nothing else").rules;
    assert.ok(picked.includes(aws));
    assert.ok(!picked.includes(github));
    assert.ok(KEYWORDS.candidates("GHP_ uppercase works too").rules.includes(github));
  });

  it("windowed generic rule finds the same secrets as a full-text run, including near window edges", () => {
    // High-entropy value (the generic rule needs entropy ≥ 3.5), built from the seeded fake generator.
    const value = fakeSecrets(5).github.slice(4, 36);
    const full = new KeywordIndex(RULESET.rules); // no windowing: the reference result
    assert.ok(full.windowed.every((w) => w === 0));
    for (const pad of [0, 1, 79, 80, 81, 200, 259, 260, 261, 5000]) {
      const text = `${"lorem ipsum ".repeat(Math.ceil(pad / 12)).slice(0, pad)} api_token = "${value}" and more text ${"dolor ".repeat(50)}`;
      const hits = scanText(text).filter((m) => m.ruleId === "generic-api-key");
      assert.deepEqual(hits.map((h) => h.secret), [value], `pad ${pad}`);
    }
  });
});

describe("detection (A2)", () => {
  const s = fakeSecrets();
  const ids: Record<keyof typeof s, string> = {
    aws: "aws-access-token",
    awsSecret: "aws-secret-access-key",
    github: "github-pat",
    openai: "openai-api-key",
    anthropic: "anthropic-api-key",
    stripe: "stripe-access-token",
    slack: "slack-bot-token",
    database: "database-url",
  };

  it("finds every seeded secret in chat-like text, with the right rule", () => {
    for (const seed of [1, 2, 3, 42, 99]) {
      const fake = fakeSecrets(seed);
      const text = [
        `here's my .env, why doesn't it work?`,
        `AWS_ACCESS_KEY_ID=${fake.aws}`,
        `AWS_SECRET_ACCESS_KEY=${fake.awsSecret}`,
        `GITHUB_TOKEN="${fake.github}"`,
        `client = OpenAI(api_key="${fake.openai}")`,
        `ANTHROPIC_API_KEY: ${fake.anthropic}`,
        `stripe.api_key = '${fake.stripe}'`,
        `SLACK_BOT_TOKEN=${fake.slack}`,
        `DATABASE_URL=${fake.database}`,
      ].join("\n");
      const found = scanText(text);
      for (const [name, value] of Object.entries(fake) as [keyof typeof fake, string][]) {
        const hit = found.find((f) => f.secret === value);
        assert.ok(hit, `seed ${seed}: missed ${name}`);
        assert.equal(hit.ruleId, ids[name], `seed ${seed}: ${name} matched ${hit.ruleId}`);
      }
      assert.equal(found.length, Object.keys(fake).length, `seed ${seed}: unexpected extra matches ${found.map((f) => f.ruleId).join(",")}`);
    }
  });

  it("finds secrets inside JSON-escaped and multi-line text", () => {
    const key = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----\n", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACDvrTzT1mJ0u2J3H6v5q9lP2kNw8u5Jz7Xq3c4n5Rk9pwAAAJiS0p7SktKe\n", "-----END OPENSSH PRIVATE KEY-----"].join("");
    assert.equal(scanText(`look at this key\n${key}\nthanks`)[0]?.ruleId, "private-key");
  });

  it("ignores placeholders, documented examples and look-alikes", () => {
    const clean = [
      "postgres://user:password@localhost:5432/db",
      "DATABASE_URL=postgres://app:${DB_PASSWORD}@db:5432/app",
      ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
      "OPENAI_API_KEY=sk-...",
      "GITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}",
      "commit 3f2a1c9e8b7d6c5a4f3e2d1c0b9a8f7e6d5c4b3a",
      "id: 0c23e3d5-90e6-4f18-9232-c5b00c3fdf32",
      "sha256-ZK5Z8m7LB2TzG8Ae4Ux1wR5R2+N0DEz1b3l5QbXvEZM= integrity",
      "token = process.env.GITHUB_TOKEN",
      "password: <your-password-here>",
      "image digest key: sha256:9b2a5c1f0e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b",
      "Public key ping-sha256: pL1Ux9qbR2ZtYy8mKcVnD4wE7sA0fH3jG6iT5oPrB1Q=",
    ].join("\n");
    assert.deepEqual(scanText(clean).map((f) => `${f.ruleId}:${mask(f.secret)}`), []);
  });

  it("keeps false positives under 2% on a clean corpus of real code (A2)", () => {
    // Real files with plenty of hashes, ids, URLs and examples: this project, its lockfile (integrity
    // hashes) and Node's type declarations (2.5 MB, identical on every OS).
    const files = [
      ...listFiles(join(root, "src")),
      ...listFiles(join(root, "scripts")),
      join(root, "package-lock.json"),
      ...listFiles(join(root, "node_modules", "@types", "node")).filter((f) => f.endsWith(".d.ts")),
    ].filter((f) => !f.endsWith("gitleaks.json"));
    let lines = 0;
    const hits: string[] = [];
    for (const f of files) {
      const text = readFileSync(f, "utf8");
      lines += text.split("\n").length;
      for (const m of scanText(text)) hits.push(`${f.slice(root.length)}: ${m.ruleId}`);
    }
    // Rate per 1,000 lines scanned; the bar is 20 per 1,000 (2%). Expect far lower.
    const rate = (hits.length / lines) * 1000;
    assert.ok(rate < 20, `${hits.length} false positives in ${lines} lines: ${hits.slice(0, 5).join("; ")}`);
    assert.ok(hits.length <= 2, `expected almost none, got ${hits.length}: ${hits.join("; ")}`);
  });

  it("skips large binary blobs (base64 images) instead of scanning them", () => {
    assert.deepEqual(scanText("A".repeat(300 * 1024)), []);
  });

  it("skips values that match a rule but aren't secrets (found in real history)", () => {
    const s = fakeSecrets(7);
    const j = (...p: string[]) => p.join("");
    const notSecrets = [
      ["AWS documentation example", j("accessKeyId: 'AKIDEXAMPLE', secretAccessKey: '", "wJalrXUtnFEMI/K7MDENG+bPxRfiCY", "EXAMPLEKEY", "'")],
      ["placeholder", j('curl https://api.acme.io -H "x-api-key: ', "YOUR_API_KEY", '"')],
      ["example password", j('{ "email": "alice@example.com", "password": "', "secret123", '" }')],
      ["UUID", j("session_token = ", "3f2b9c1e-8d4a-4f6b-9e2d-7a1c5b8e0f34")],
      ["public key", j("signing public key: ", "ed25519:", s.awsSecret.replace(/[/+]/g, "x"), "Q")],
      ["GitHub prefix inside a longer string", j("blob=", "Zk3_", s.github.replace("ghp_", "ghu_"), "Xq9")],
      ["rule definition", j("232-regex = '''", "bedrock-api-key-", "YmVkcm9jay5hbWF6b25hd3MuY29t", "'''")],
      ["public Bedrock prefix alone", j('const bedrock = j("bedrock-api-key-", "', "YmVkcm9jay5hbWF6b25hd3MuY29t", '", rest);')],
    ];
    for (const [what, text] of notSecrets) assert.deepEqual(scanText(text as string).map((m) => m.ruleId), [], `${what} was reported`);
  });

  it("still finds the real thing next to those patterns", () => {
    const s = fakeSecrets(7);
    const j = (...p: string[]) => p.join("");
    assert.equal(scanText(`GITHUB_TOKEN=${s.github}\n`)[0]?.secret, s.github);
    assert.equal(scanText(`"password": "${s.awsSecret.slice(0, 16).replace(/[/+]/g, "k")}"`)[0]?.ruleId, "hashicorp-tf-password");
    // Short-lived Bedrock tokens: the whole token is the secret, not gitleaks' fixed prefix.
    const bedrock = j("bedrock-api-key-", "YmVkcm9jay5hbWF6b25hd3MuY29t", Buffer.from(`/?Action=CallWithBearerToken&X-Amz-Credential=${s.aws}`).toString("base64"));
    assert.equal(scanText(`AWS_BEARER_TOKEN_BEDROCK=${bedrock}\n`)[0]?.secret, bedrock);
  });

  it("runs keyword = value rules only near their keywords, so a 1 MB tool output stays fast", () => {
    // A real session had 1 MB strings where okta/sumo rules each took 1–2.5 s over the whole text.
    const word = "x".repeat(60);
    const filler = Array.from({ length: 16_000 }, (_, i) => (i % 4000 === 0 ? `${word}okta${word}sumo` : word)).join(" ");
    const token = "00" + Array.from({ length: 40 }, (_, i) => "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW0xYzCqRsTuVw"[(i * 7) % 41]).join("");
    const text = `${filler}\nOKTA_API_TOKEN = ${token}\n`;
    const started = performance.now();
    const hits = scanText(text);
    const ms = performance.now() - started;
    assert.ok(hits.some((h) => h.ruleId === "okta-access-token" && h.secret === token), "okta token near the end still found");
    assert.ok(ms < 500, `took ${ms.toFixed(0)} ms`);
  });
});

describe("helpers", () => {
  it("entropy", () => {
    assert.equal(entropy("aaaa"), 0);
    assert.equal(entropy("ab"), 1);
    assert.ok(entropy(fakeSecrets().github) > 4);
  });

  it("masks to four characters whatever the length", () => {
    assert.equal(mask("sk-proj-abcdef"), "sk-p…");
    assert.equal(mask("ab"), "ab…");
  });

  it("names secret types readably", () => {
    assert.equal(typeName("aws-access-token"), "AWS access key");
    assert.equal(typeName("github-fine-grained-pat"), "GitHub token");
    assert.equal(typeName("huggingface-access-token"), "Hugging Face access token");
  });
});

function listFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? listFiles(p) : [p];
  });
}
