import { AGENT_NAMES, type Agent, type Finding, type Status } from "./model.js";
import type { ScanResult } from "./scan.js";
import { rotateUrl, type VerifyCall } from "./verify.js";

export const STATUS_WORD: Record<Status, string> = { live: "LIVE", "live-restricted": "LIVE (restricted)", dead: "DEAD", unknown: "UNKNOWN" };

const fmtBytes = (n: number) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${Math.round(n / 1e3)} KB` : `${n} B`);
const fmtDate = (d: Date | undefined) => (d ? d.toLocaleDateString("en-US", { month: "short", day: "2-digit", year: d.getFullYear() === new Date().getFullYear() ? undefined : "numeric" }) : "—");

function agentsLabel(agents: Agent[]): string {
  const first = AGENT_NAMES[agents[0] as Agent];
  return agents.length > 1 ? `${first} +${agents.length - 1}` : first;
}

export interface TerminalStyle {
  bold(s: string): string;
  dim(s: string): string;
  red(s: string): string;
  green(s: string): string;
  yellow(s: string): string;
}

export function sourcesLine(summary: ScanResult["summary"]): { found: string; skipped: string } {
  const found: string[] = [];
  const skipped: string[] = [];
  for (const [agent, s] of summary) {
    if (s.files > 0) found.push(`${AGENT_NAMES[agent]} (${s.note})`);
    else skipped.push(`${AGENT_NAMES[agent]}: ${s.note}`);
  }
  return { found: found.join(" · ") || "none", skipped: skipped.join(" · ") };
}

export function renderTerminal(r: ScanResult, opts: { version: string; style: TerminalStyle; verified: boolean; calls: VerifyCall[]; details: boolean }): string {
  const s = opts.style;
  const out: string[] = [];
  out.push(`${s.bold("chatleaks")} v${opts.version} · scanning AI chat history on this machine ${s.dim("(nothing leaves it)")}`, "");
  if (r.summary.size > 0) {
    const { found, skipped } = sourcesLine(r.summary);
    out.push(`  ${"Sources found".padEnd(15)} ${found}`);
    if (skipped) out.push(`  ${"Skipped".padEnd(15)} ${s.dim(skipped)}`);
  }
  out.push(`  ${"Scanned".padEnd(15)} ${fmtBytes(r.bytes)} in ${(r.ms / 1000).toFixed(1)}s`);
  const hidden = hiddenLine(r.hidden);
  if (hidden) out.push(`  ${"Not shown".padEnd(15)} ${s.dim(hidden)}`);
  for (const e of r.errors) out.push(`  ${s.yellow("couldn't read")} ${e.path}: ${e.message}`);
  out.push("");

  if (r.findings.length === 0) {
    out.push(`  ${s.green("No secrets found.")}`);
    return out.join("\n");
  }
  const places = r.findings.reduce((n, f) => n + f.places.length, 0);
  out.push(`  ${s.bold(`${r.findings.length} secret${r.findings.length === 1 ? "" : "s"} found in ${places} place${places === 1 ? "" : "s"}`)}`, "");

  const rows = r.findings.map((f) => [f.id, f.type, f.masked, agentsLabel(f.agents), fmtDate(f.lastSeen), String(f.places.length), statusCell(f, opts.verified)]);
  const head = ["ID", "TYPE", "VALUE", "AGENT", "LAST SEEN", "PLACES", "STATUS"];
  const widths = head.map((h, i) => Math.min(28, Math.max(h.length, ...rows.map((row) => (row[i] as string).length))));
  const fit = (v: string, w: number) => (v.length > w ? `${v.slice(0, w - 1)}…` : v.padEnd(w));
  out.push(`  ${s.dim(head.map((h, i) => fit(h, widths[i] as number)).join("  "))}`);
  r.findings.forEach((f, i) => {
    const row = rows[i] as string[];
    const cells = row.map((v, j) => fit(v, widths[j] as number));
    const status = cells[6] as string;
    cells[6] = f.status === "live" || f.status === "live-restricted" ? s.red(status) : f.status === "dead" ? s.green(status) : s.dim(status);
    out.push(`  ${cells.join("  ")}`);
    if (opts.details) for (const p of f.places) out.push(`  ${s.dim(`        ${p.locator}`)}`);
  });

  if (opts.verified) {
    out.push("", `  ${s.bold("Checked with read-only calls")} ${s.dim(`(${opts.calls.length})`)}`);
    for (const c of opts.calls) out.push(`  ${s.dim(`${c.method} ${c.url} → ${c.status ?? "no response"}`)}  ${STATUS_WORD[c.result]}  ${c.findingId}`);
    // An AWS secret key is rotated together with its access key, so it isn't listed on its own.
    const live = r.findings.filter((f) => (f.status === "live" || f.status === "live-restricted") && !(f.ruleId === "aws-secret-access-key" && r.findings.some((o) => o.pairedSecret === f.secret)));
    if (live.length > 0) {
      out.push("", `  ${s.bold("Rotate these now")}`);
      for (const f of live) out.push(`  ${f.id}  ${f.type.padEnd(22)} ${rotateUrl(f) ?? "revoke it where it was issued"}`);
    }
  }

  out.push("");
  const next: [string, string][] = [];
  if (!opts.verified) next.push(["chatleaks --verify", "check which ones still work (read-only calls)"]);
  next.push(["chatleaks --redact", "remove them from history (backup first)"]);
  next.push(["chatleaks --card", "make a shareable card (counts only)"]);
  next.forEach(([cmd, what], i) => out.push(`  ${i === 0 ? "Next:  " : "       "}${cmd.padEnd(20)} ${s.dim(what)}`));
  return out.join("\n");
}

/** "8 local dev databases with default passwords (--include-local) · 2 ignored (chatleaks ignore --list)" */
export function hiddenLine(h: ScanResult["hidden"]): string {
  const parts: string[] = [];
  if (h.localDev > 0) parts.push(`${h.localDev} local dev database${h.localDev === 1 ? "" : "s"} with default passwords (--include-local)`);
  if (h.ignored > 0) parts.push(`${h.ignored} ignored (chatleaks ignore --list)`);
  return parts.join(" · ");
}

function statusCell(f: Finding, verified: boolean): string {
  if (!verified || !f.status) return "? run --verify";
  return STATUS_WORD[f.status];
}

/** Full JSON report. Values are never included, only the masked form. */
export function toJson(r: ScanResult, opts: { version: string; verified: boolean; calls: VerifyCall[] }) {
  return {
    version: opts.version,
    scannedBytes: r.bytes,
    durationMs: r.ms,
    sources: [...r.summary].map(([agent, s]) => ({ agent, name: AGENT_NAMES[agent], files: s.files, note: s.note })),
    findings: r.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      type: f.type,
      masked: f.masked,
      length: f.secret.length,
      agents: f.agents,
      places: f.places.map((p) => ({ agent: p.agent, path: p.path, locator: p.locator })),
      firstSeen: f.firstSeen?.toISOString() ?? null,
      lastSeen: f.lastSeen?.toISOString() ?? null,
      status: opts.verified ? (f.status ?? "unknown") : "unchecked",
      statusDetail: f.statusDetail ?? null,
      rotateUrl: rotateUrl(f) ?? null,
    })),
    hidden: r.hidden,
    verifyCalls: opts.calls.map((c) => ({ findingId: c.findingId, method: c.method, url: c.url, status: c.status ?? null, result: c.result })),
    errors: r.errors,
  };
}

/** Team mode: numbers only. No values, no paths, nothing that identifies a project. */
export function toCountsJson(r: ScanResult, opts: { version: string; verified: boolean }) {
  const byAgent: Record<string, number> = {};
  const byType: Record<string, number> = {};
  for (const f of r.findings) {
    for (const a of f.agents) byAgent[a] = (byAgent[a] ?? 0) + 1;
    byType[f.type] = (byType[f.type] ?? 0) + 1;
  }
  return {
    version: opts.version,
    secrets: r.findings.length,
    places: r.findings.reduce((n, f) => n + f.places.length, 0),
    live: opts.verified ? r.findings.filter((f) => f.status === "live" || f.status === "live-restricted").length : null,
    byAgent,
    byType,
  };
}
