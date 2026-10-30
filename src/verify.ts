import { createHash, createHmac } from "node:crypto";
import type { Finding, Status } from "./model.js";

export interface VerifyCall {
  findingId: string;
  method: string;
  url: string;
  /** HTTP status, or undefined when the request failed. */
  status?: number;
  result: Status;
}

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal: AbortSignal }) => Promise<{ status: number; text(): Promise<string> }>;

interface Check {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  /** Maps the response to a status. */
  read(status: number, body: string): Status;
}

const byStatus = (status: number): Status => (status === 200 ? "live" : status === 401 ? "dead" : "unknown");

/**
 * One documented, read-only request per provider. Only these hosts are ever contacted, and only for
 * a secret that provider issued. Database URLs are never connected to.
 */
function checkFor(f: Finding, now: Date): Check | undefined {
  const s = f.secret;
  if (f.ruleId.startsWith("github")) {
    return { method: "GET", url: "https://api.github.com/user", headers: { authorization: `token ${s}`, "user-agent": "chatleaks", accept: "application/vnd.github+json" }, read: byStatus };
  }
  if (f.ruleId === "openai-api-key") {
    return { method: "GET", url: "https://api.openai.com/v1/models", headers: { authorization: `Bearer ${s}` }, read: (st) => (st === 403 ? "live-restricted" : byStatus(st)) };
  }
  if (f.ruleId.startsWith("anthropic")) {
    return { method: "GET", url: "https://api.anthropic.com/v1/models", headers: { "x-api-key": s, "anthropic-version": "2023-06-01" }, read: (st) => (st === 403 ? "live-restricted" : byStatus(st)) };
  }
  if (f.ruleId === "slack-bot-token" || f.ruleId === "slack-user-token" || f.ruleId === "slack-legacy-token") {
    return {
      method: "POST",
      url: "https://slack.com/api/auth.test",
      headers: { authorization: `Bearer ${s}`, "content-type": "application/x-www-form-urlencoded" },
      body: "",
      read: (st, body) => {
        if (st !== 200) return "unknown";
        try {
          const json = JSON.parse(body) as { ok?: boolean; error?: string };
          if (json.ok === true) return "live";
          return ["invalid_auth", "token_revoked", "account_inactive", "token_expired", "not_authed"].includes(json.error ?? "") ? "dead" : "unknown";
        } catch {
          return "unknown";
        }
      },
    };
  }
  if (f.ruleId === "stripe-access-token") {
    return {
      method: "GET",
      url: "https://api.stripe.com/v1/balance",
      headers: { authorization: `Basic ${Buffer.from(`${s}:`).toString("base64")}` },
      // Restricted keys without balance read permission answer 403 but are valid.
      read: (st) => (st === 403 ? "live-restricted" : byStatus(st)),
    };
  }
  if (f.ruleId === "aws-access-token" && f.pairedSecret) {
    const body = "Action=GetCallerIdentity&Version=2011-06-15";
    const headers = signAwsV4({ method: "POST", host: "sts.amazonaws.com", path: "/", query: "", body, region: "us-east-1", service: "sts", accessKeyId: s, secretAccessKey: f.pairedSecret, now, contentType: "application/x-www-form-urlencoded; charset=utf-8" });
    return {
      method: "POST",
      url: "https://sts.amazonaws.com/",
      headers,
      body,
      read: (st, text) => (st === 200 ? "live" : st === 403 && /InvalidClientTokenId/.test(text) ? "dead" : "unknown"),
    };
  }
  return undefined;
}

/** Why a finding can't be checked, shown next to "unknown". */
export function uncheckableReason(f: Finding): string {
  if (f.ruleId === "database-url") return "not checked: chatleaks never connects to databases";
  if (f.ruleId === "aws-access-token") return "not checked: no matching secret access key found next to it";
  if (f.ruleId === "aws-secret-access-key") return "checked together with its access key";
  return "no read-only check for this type";
}

/**
 * Checks every finding that has a documented read-only endpoint. One call per secret, 5 second
 * timeout, no retries, at most `concurrency` calls at a time. Returns every call made.
 */
export async function verifyFindings(findings: Finding[], opts: { fetch?: FetchLike; concurrency?: number; timeoutMs?: number; now?: Date } = {}): Promise<VerifyCall[]> {
  const doFetch = opts.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const now = opts.now ?? new Date();
  const queue = findings.map((f) => ({ f, check: checkFor(f, now) }));
  for (const { f, check } of queue) {
    if (!check) {
      f.status = "unknown";
      f.statusDetail = uncheckableReason(f);
    }
  }
  const work = queue.filter((q): q is { f: Finding; check: Check } => q.check !== undefined);
  const calls: VerifyCall[] = [];
  let next = 0;
  const worker = async () => {
    while (next < work.length) {
      const { f, check } = work[next++] as { f: Finding; check: Check };
      const call: VerifyCall = { findingId: f.id, method: check.method, url: check.url, result: "unknown" };
      try {
        const init: Parameters<FetchLike>[1] = { method: check.method, headers: check.headers, signal: AbortSignal.timeout(opts.timeoutMs ?? 5000) };
        if (check.body !== undefined) init.body = check.body;
        const res = await doFetch(check.url, init);
        call.status = res.status;
        call.result = check.read(res.status, await res.text());
      } catch {
        call.result = "unknown";
      }
      f.status = call.result;
      f.statusDetail = `${check.method} ${check.url} → ${call.status ?? "no response"}`;
      calls.push(call);
    }
  };
  await Promise.all(Array.from({ length: Math.min(opts.concurrency ?? 4, work.length) }, worker));
  // The secret key of a pair shares its access key's result.
  for (const f of findings) {
    if (f.ruleId !== "aws-secret-access-key") continue;
    const owner = findings.find((o) => o.pairedSecret === f.secret && o.status);
    if (owner?.status) {
      f.status = owner.status;
      f.statusDetail = `checked with access key ${owner.masked}`;
    }
  }
  return calls;
}

export interface SigV4Input {
  method: string;
  host: string;
  path: string;
  query: string;
  body: string;
  region: string;
  service: string;
  accessKeyId: string;
  secretAccessKey: string;
  now: Date;
  contentType: string;
}

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const hmac = (key: Buffer | string, s: string) => createHmac("sha256", key).update(s, "utf8").digest();

/** AWS Signature Version 4 headers for a request with content-type, host and x-amz-date signed. */
export function signAwsV4(r: SigV4Input): Record<string, string> {
  const amzDate = r.now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const date = amzDate.slice(0, 8);
  const canonicalHeaders = `content-type:${r.contentType}\nhost:${r.host}\nx-amz-date:${amzDate}\n`;
  const signedHeaders = "content-type;host;x-amz-date";
  const canonicalRequest = [r.method, r.path, r.query, canonicalHeaders, signedHeaders, sha256(r.body)].join("\n");
  const scope = `${date}/${r.region}/${r.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${r.secretAccessKey}`, date), r.region), r.service), "aws4_request");
  const signature = createHmac("sha256", key).update(stringToSign, "utf8").digest("hex");
  return {
    "content-type": r.contentType,
    "x-amz-date": amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${r.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

/** Where each kind of secret is revoked or rotated. */
export function rotateUrl(f: Finding): string | undefined {
  const id = f.ruleId;
  const table: [RegExp, string][] = [
    [/^aws/, "https://console.aws.amazon.com/iam/home#/security_credentials"],
    [/^github/, "https://github.com/settings/tokens"],
    [/^gitlab/, "https://gitlab.com/-/user_settings/personal_access_tokens"],
    [/^openai/, "https://platform.openai.com/api-keys"],
    [/^anthropic/, "https://console.anthropic.com/settings/keys"],
    [/^stripe/, "https://dashboard.stripe.com/apikeys"],
    [/^slack/, "https://api.slack.com/apps"],
    [/^gcp|^google/, "https://console.cloud.google.com/apis/credentials"],
    [/^huggingface/, "https://huggingface.co/settings/tokens"],
    [/^sendgrid/, "https://app.sendgrid.com/settings/api_keys"],
    [/^digitalocean/, "https://cloud.digitalocean.com/account/api/tokens"],
    [/^cloudflare/, "https://dash.cloudflare.com/profile/api-tokens"],
    [/^vercel/, "https://vercel.com/account/tokens"],
    [/^npm/, "https://docs.npmjs.com/revoking-access-tokens"],
  ];
  return table.find(([re]) => re.test(id))?.[1];
}
