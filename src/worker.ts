import { parentPort } from "node:worker_threads";
import { scanText } from "./detect.js";
import type { SourceFile } from "./model.js";
import { readChunks } from "./readers.js";

/** What a worker sends back per file. Secret values stay inside this process (main thread ↔ worker). */
export interface WorkerMatch {
  ruleId: string;
  secret: string;
  locator: string;
  context: string;
  timestamp?: number;
}

export type WorkerReply = { path: string; matches: WorkerMatch[] } | { path: string; error: string };

/** Scans one file; shared by the main thread and worker threads. */
export async function scanFile(source: SourceFile): Promise<WorkerMatch[]> {
  const out: WorkerMatch[] = [];
  for await (const batch of readChunks(source)) {
    for (const chunk of batch) {
      for (const m of scanText(chunk.text)) {
        const match: WorkerMatch = { ruleId: m.ruleId, secret: m.secret, locator: chunk.locator, context: m.context };
        if (chunk.timestamp) match.timestamp = chunk.timestamp.getTime();
        out.push(match);
      }
    }
  }
  return out;
}

parentPort?.on("message", async (source: SourceFile) => {
  try {
    parentPort?.postMessage({ path: source.path, matches: await scanFile(source) } satisfies WorkerReply);
  } catch (err) {
    parentPort?.postMessage({ path: source.path, error: (err as Error).message } satisfies WorkerReply);
  }
});
