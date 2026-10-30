import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { scan } from "../src/scan.js";
import { rotateUrl, signAwsV4, verifyFindings, type FetchLike } from "../src/verify.js";
import { buildHome, cleanup } from "./helpers.js";

after(cleanup);

/** A fake network that records every request and answers from a table. */
function mockFetch(answers: Record<string, { status: number; body?: string }>) {
  const calls: { method: string; url: string; headers: Record<string, string>; body?: string }[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const fetch: FetchLike = async (url, init) => {
    calls.push({ method: init.method, url, headers: init.headers, ...(init.body !== undefined ? { body: init.body } : {}) });
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    await new Promise((r) => setTimeout(r, 5));
    inFlight--;
    const a = answers[url];
    if (!a) throw new Error(`unexpected request to ${url}`);
    return { status: a.status, text: async () => a.body ?? "" };
  };
  return { fetch, calls, maxInFlight: () => maxInFlight };
}

describe("--verify (F4, A7)", () => {
  it("calls only the documented read-only endpoints, once per secret, and reads the answers", async () => {
    const h = buildHome();
    const { findings } = await scan({ env: h.env });
    const net = mockFetch({
      "https://api.github.com/user": { status: 200 },
      "https://api.openai.com/v1/models": { status: 401 },
      "https://api.anthropic.com/v1/models": { status: 200 },
      "https://slack.com/api/auth.test": { status: 200, body: '{"ok":false,"error":"invalid_auth"}' },
      "https://api.stripe.com/v1/balance": { status: 403 },
      "https://sts.amazonaws.com/": { status: 200, body: "<GetCallerIdentityResponse/>" },
    });
    const calls = await verifyFindings(findings, { fetch: net.fetch });

    assert.deepEqual(
      net.calls.map((c) => `${c.method} ${c.url}`).sort(),
      ["GET https://api.anthropic.com/v1/models", "GET https://api.github.com/user", "GET https://api.openai.com/v1/models", "GET https://api.stripe.com/v1/balance", "POST https://slack.com/api/auth.test", "POST https://sts.amazonaws.com/"],
    );
    assert.equal(calls.length, 6, "one call per checkable secret; database URL and AWS secret key make none");
    assert.ok(net.maxInFlight() <= 4, `at most 4 at a time (saw ${net.maxInFlight()})`);

    const status = (value: string) => findings.find((f) => f.secret === value)?.status;
    assert.equal(status(h.secrets.github), "live");
    assert.equal(status(h.secrets.openai), "dead");
    assert.equal(status(h.secrets.anthropic), "live");
    assert.equal(status(h.secrets.slack), "dead");
    assert.equal(status(h.secrets.stripe), "live-restricted");
    assert.equal(status(h.secrets.aws), "live");
    assert.equal(status(h.secrets.awsSecret), "live", "the secret key shares its access key's result");
    const db = findings.find((f) => f.secret === h.secrets.database);
    assert.equal(db?.status, "unknown");
    assert.match(db?.statusDetail ?? "", /never connects to databases/);

    // Each secret goes only to its own issuer, in the documented header.
    const gh = net.calls.find((c) => c.url.includes("github"));
    assert.equal(gh?.headers.authorization, `token ${h.secrets.github}`);
    assert.ok(!net.calls.some((c) => c.url.includes("github") && JSON.stringify(c).includes(h.secrets.openai)));
    const sts = net.calls.find((c) => c.url.includes("amazonaws"));
    assert.match(sts?.headers.authorization ?? "", new RegExp(`^AWS4-HMAC-SHA256 Credential=${h.secrets.aws}/\\d{8}/us-east-1/sts/aws4_request`));
    assert.ok(!JSON.stringify(sts).includes(h.secrets.awsSecret), "the AWS secret key is never sent, only its signature");
  });

  it("treats failures and timeouts as unknown, without retrying", async () => {
    const h = buildHome();
    const { findings } = await scan({ env: h.env, agents: ["mcp-config"] });
    let attempts = 0;
    const calls = await verifyFindings(findings, {
      fetch: async () => {
        attempts++;
        throw new Error("network down");
      },
    });
    assert.equal(attempts, 1);
    assert.equal(calls[0]?.result, "unknown");
    assert.equal(findings[0]?.status, "unknown");
  });

  it("signs AWS requests exactly like the AWS documentation example (SigV4)", () => {
    const h = signAwsV4({
      method: "GET",
      host: "iam.amazonaws.com",
      path: "/",
      query: "Action=ListUsers&Version=2010-05-08",
      body: "",
      region: "us-east-1",
      service: "iam",
      accessKeyId: "AKIDEXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
      now: new Date("2015-08-30T12:36:00Z"),
      contentType: "application/x-www-form-urlencoded; charset=utf-8",
    });
    assert.match(h.authorization ?? "", /Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7$/);
    assert.equal(h["x-amz-date"], "20150830T123600Z");
  });

  it("links to where each kind of secret is rotated (F7)", async () => {
    const h = buildHome();
    const { findings } = await scan({ env: h.env });
    const url = (value: string) => rotateUrl(findings.find((f) => f.secret === value) as never);
    assert.equal(url(h.secrets.github), "https://github.com/settings/tokens");
    assert.equal(url(h.secrets.aws), "https://console.aws.amazon.com/iam/home#/security_credentials");
    assert.equal(url(h.secrets.openai), "https://platform.openai.com/api-keys");
    assert.equal(url(h.secrets.database), undefined);
  });
});
