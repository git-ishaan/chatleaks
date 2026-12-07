import { createHash } from "node:crypto";
import type { Finding, Match } from "./model.js";

export const hashOf = (secret: string) => createHash("sha256").update(secret).digest("hex");

/** First 4 characters and an ellipsis. Never more, whatever the length. */
export function mask(secret: string): string {
  return `${[...secret].slice(0, 4).join("")}…`;
}

/** Words that read better in a specific case than in sentence case. */
const WORDS: Record<string, string> = {
  aws: "AWS", gcp: "GCP", api: "API", jwt: "JWT", ssh: "SSH", pat: "PAT", url: "URL", id: "ID", oauth: "OAuth", pgp: "PGP", rsa: "RSA", ssl: "SSL",
  openai: "OpenAI", github: "GitHub", gitlab: "GitLab", anthropic: "Anthropic", stripe: "Stripe", slack: "Slack", google: "Google", azure: "Azure",
  npm: "npm", pypi: "PyPI", digitalocean: "DigitalOcean", sendgrid: "SendGrid", twilio: "Twilio", huggingface: "Hugging Face", heroku: "Heroku",
  hashicorp: "HashiCorp", vault: "Vault", cloudflare: "Cloudflare", datadog: "Datadog", sentry: "Sentry", shopify: "Shopify", mailgun: "Mailgun",
  discord: "Discord", telegram: "Telegram", gcs: "GCS", gitter: "Gitter", jfrog: "JFrog", postman: "Postman", vercel: "Vercel", supabase: "Supabase",
};

const NAMES: Record<string, string> = {
  "aws-access-token": "AWS access key",
  "aws-secret-access-key": "AWS secret key",
  "database-url": "Database URL",
  "generic-api-key": "Generic secret",
  "private-key": "Private key",
  "jwt": "JWT",
  "openai-api-key": "OpenAI key",
  "anthropic-api-key": "Anthropic key",
  "anthropic-admin-api-key": "Anthropic admin key",
  "github-pat": "GitHub token",
  "github-fine-grained-pat": "GitHub token",
  "github-oauth": "GitHub OAuth token",
  "slack-bot-token": "Slack bot token",
  "slack-user-token": "Slack user token",
  "stripe-access-token": "Stripe key",
  "gcp-api-key": "Google API key",
};

/** "github-fine-grained-pat" → "GitHub token"; unknown ids become sentence case with known words fixed. */
export function typeName(ruleId: string): string {
  const known = NAMES[ruleId];
  if (known) return known;
  const words = ruleId.split("-").map((w) => WORDS[w] ?? w);
  const first = words[0] ?? ruleId;
  return [first.charAt(0).toUpperCase() + first.slice(1), ...words.slice(1)].join(" ");
}

/** Merges matches of the same value (by sha256) into one finding with every place it appeared. */
export function aggregate(matches: Match[]): Finding[] {
  const byHash = new Map<string, Finding>();
  for (const m of matches) {
    const hash = hashOf(m.secret);
    let f = byHash.get(hash);
    if (!f) {
      f = { id: hash.slice(0, 6), ruleId: m.ruleId, type: typeName(m.ruleId), secret: m.secret, masked: mask(m.secret), agents: [], places: [] };
      byHash.set(hash, f);
    }
    if (f.ruleId.startsWith("generic") && !m.ruleId.startsWith("generic")) {
      f.ruleId = m.ruleId;
      f.type = typeName(m.ruleId);
    }
    if (!f.agents.includes(m.source.agent)) f.agents.push(m.source.agent);
    if (!f.places.some((p) => p.path === m.source.path && p.locator === m.locator)) {
      f.places.push({ agent: m.source.agent, path: m.source.path, locator: m.locator, format: m.source.format });
    }
    if (m.timestamp) {
      if (!f.firstSeen || m.timestamp < f.firstSeen) f.firstSeen = m.timestamp;
      if (!f.lastSeen || m.timestamp > f.lastSeen) f.lastSeen = m.timestamp;
    }
  }
  return [...byHash.values()].sort((a, b) => (b.lastSeen?.getTime() ?? 0) - (a.lastSeen?.getTime() ?? 0) || a.type.localeCompare(b.type));
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "0.0.0.0", "host.docker.internal"]);
const DEFAULT_PASSWORDS = new Set(["postgres", "password", "root", "admin", "secret", "changeme", "example", "test", "dev", "mysql", "redis", "guest", "pass", "1234", "123456"]);

/**
 * A database URL on this machine with a default password (postgres:postgres@localhost, user = password):
 * a local dev database, not a leaked credential. A local URL with a real password is still reported.
 */
export function isLocalDevDatabase(f: Pick<Finding, "ruleId" | "secret">): boolean {
  if (f.ruleId !== "database-url") return false;
  let url: URL;
  try {
    url = new URL(f.secret);
  } catch {
    return false;
  }
  const password = decodeURIComponent(url.password);
  return LOCAL_HOSTS.has(url.hostname) && (password === decodeURIComponent(url.username) || DEFAULT_PASSWORDS.has(password.toLowerCase()));
}

/** Pairs each AWS access key with a secret access key found in the same context, for verification. */
export function pairAwsKeys(findings: Finding[], matches: Match[]): void {
  const secretKeys = matches.filter((m) => m.ruleId === "aws-secret-access-key");
  for (const f of findings) {
    if (f.ruleId !== "aws-access-token") continue;
    const near = matches.filter((m) => m.secret === f.secret).flatMap((m) => secretKeys.filter((s) => s.locator === m.locator || m.context.includes(s.secret)));
    if (near[0]) f.pairedSecret = near[0].secret;
  }
}
