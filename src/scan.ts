import { statSync } from "node:fs";
import { availableParallelism } from "node:os";
import { Worker } from "node:worker_threads";
import { aggregate, hashOf, isLocalDevDatabase, pairAwsKeys } from "./findings.js";
import type { Agent, Finding, Match, SourceFile } from "./model.js";
import { discover, type Env } from "./sources.js";
import { scanFile, type WorkerMatch, type WorkerReply } from "./worker.js";

export interface ScanOptions {
  env: Env;
  /** Only these agents (default all). */
  agents?: readonly Agent[] | undefined;
  /** Scan these files instead of discovering sources (e.g. an exported chat). */
  files?: SourceFile[] | undefined;
  onProgress?: ((done: number, total: number, file: SourceFile) => void) | undefined;
  /** Worker threads to use; 0 scans on the main thread. Default: decided by the amount of data. */
  workers?: number;
  /** Report local dev database URLs with default passwords too (hidden by default). */
  includeLocal?: boolean;
  /** sha256 hashes of values the user marked as not a leak (`chatleaks ignore`). */
  ignored?: ReadonlySet<string>;
}

export interface ScanResult {
  findings: Finding[];
  /** Every raw sighting, needed by --redact. Holds secret values: never print. */
  matches: Match[];
  sources: SourceFile[];
  summary: Map<Agent, { files: number; note: string }>;
  bytes: number;
  ms: number;
  /** Files that couldn't be read, with the reason. */
  errors: { path: string; message: string }[];
  /** Findings left out of `findings`: local dev databases and ones the user ignored. */
  hidden: { localDev: number; ignored: number };
}

/** Below this, starting worker threads costs more than it saves. */
const PARALLEL_THRESHOLD = 64 * 1024 * 1024;

/**
 * Secret-scanner rule files contain the patterns themselves (gitleaks' Bedrock rule is a literal token
 * prefix), so scanning them only finds the rules. gitleaks skips its own config the same way.
 */
const RULE_FILES = /(^|[\\/])(?:\.?gitleaks\.toml|gitleaks\.json)$/;

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const started = Date.now();
  const found = opts.files ? { files: opts.files, summary: new Map() } : discover(opts.env, opts.agents);
  const discovered = { ...found, files: found.files.filter((f) => !RULE_FILES.test(f.path)) };
  const sizes = new Map<string, { size: number; mtime: Date }>();
  let bytes = 0;
  for (const f of discovered.files) {
    try {
      const st = statSync(f.path);
      sizes.set(f.path, { size: st.size, mtime: st.mtime });
      bytes += st.size;
    } catch {
      // Reported as an error when it's read.
    }
  }

  // Measured on a 2-vCPU runner: 2 workers were slower than the main thread alone, so workers start at 4 cores.
  const cores = availableParallelism();
  const workerCount = opts.workers ?? (bytes >= PARALLEL_THRESHOLD && discovered.files.length > 1 && cores >= 4 ? Math.min(8, cores, discovered.files.length) : 0);
  const results = workerCount > 0 ? await scanInWorkers(discovered.files, workerCount, opts.onProgress) : await scanHere(discovered.files, opts.onProgress);

  const matches: Match[] = [];
  const errors: ScanResult["errors"] = [];
  for (const source of discovered.files) {
    const r = results.get(source.path);
    if (!r || "error" in r) {
      errors.push({ path: source.path, message: r && "error" in r ? r.error : "not read" });
      continue;
    }
    // Files without timestamps inside (shell history, configs) are dated by their last change.
    const mtime = sizes.get(source.path)?.mtime;
    for (const m of r.matches) {
      const match: Match = { ruleId: m.ruleId, secret: m.secret, source, locator: m.locator, context: m.context };
      const ts = m.timestamp !== undefined ? new Date(m.timestamp) : mtime;
      if (ts) match.timestamp = ts;
      matches.push(match);
    }
  }
  // AWS secret keys are reported, but also used to verify the access key they belong to.
  const all = aggregate(matches);
  pairAwsKeys(all, matches);
  const hidden = { localDev: 0, ignored: 0 };
  const findings = all.filter((f) => {
    if (opts.ignored?.has(hashOf(f.secret))) return hidden.ignored++, false;
    if (!opts.includeLocal && isLocalDevDatabase(f)) return hidden.localDev++, false;
    return true;
  });
  return { findings, matches, sources: discovered.files, summary: discovered.summary, bytes, ms: Date.now() - started, errors, hidden };
}

type Results = Map<string, { matches: WorkerMatch[] } | { error: string }>;

async function scanHere(files: SourceFile[], onProgress: ScanOptions["onProgress"]): Promise<Results> {
  const results: Results = new Map();
  let done = 0;
  for (const f of files) {
    try {
      results.set(f.path, { matches: await scanFile(f) });
    } catch (err) {
      results.set(f.path, { error: (err as Error).message });
    }
    onProgress?.(++done, files.length, f);
  }
  return results;
}

/** Biggest files first, handed to whichever worker is free. */
async function scanInWorkers(files: SourceFile[], count: number, onProgress: ScanOptions["onProgress"]): Promise<Results> {
  const results: Results = new Map();
  const queue = [...files].sort((a, b) => sizeOf(b) - sizeOf(a));
  let done = 0;
  const run = () =>
    new Promise<void>((resolve, reject) => {
      const worker = new Worker(new URL("./worker.js", import.meta.url));
      const next = () => {
        const f = queue.shift();
        if (!f) {
          void worker.terminate().then(() => resolve());
          return;
        }
        worker.postMessage(f);
      };
      worker.on("message", (reply: WorkerReply) => {
        results.set(reply.path, "error" in reply ? { error: reply.error } : { matches: reply.matches });
        const f = files.find((x) => x.path === reply.path);
        if (f) onProgress?.(++done, files.length, f);
        next();
      });
      worker.on("error", reject);
      next();
    });
  await Promise.all(Array.from({ length: count }, run));
  return results;
}

const sizeOf = (f: SourceFile) => {
  try {
    return statSync(f.path).size;
  } catch {
    return 0;
  }
};
