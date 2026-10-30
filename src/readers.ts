import { createReadStream, readFileSync, statSync } from "node:fs";
import { open } from "node:fs/promises";
import { StringDecoder } from "node:string_decoder";
import { createInterface } from "node:readline";
import type { Chunk, SourceFile } from "./model.js";
import { openSqlite } from "./sqlite.js";

const MAX_JSON_BYTES = 200 * 1024 * 1024;
const TEXT_BLOCK_LINES = 400;
const TEXT_OVERLAP_LINES = 40;

/**
 * Reads a source file as batches of text chunks. Streams JSONL and text, so multi-GB histories never sit
 * in memory at once; batching keeps per-line async overhead out of the hot path.
 */
export async function* readChunks(file: SourceFile): AsyncGenerator<Chunk[]> {
  switch (file.format) {
    case "jsonl":
      yield* readJsonl(file.path);
      return;
    case "json":
      yield* batches(readJson(file.path));
      return;
    case "text":
      yield* batches(file.agent === "shell" && /zsh_history$/.test(file.path) ? readZshHistory(file.path) : readText(file.path));
      return;
    case "sqlite":
      yield* batches(readSqlite(file.path));
      return;
  }
}

async function* batches(source: AsyncGenerator<Chunk>, size = 256): AsyncGenerator<Chunk[]> {
  let batch: Chunk[] = [];
  for await (const c of source) {
    batch.push(c);
    if (batch.length >= size) {
      yield batch;
      batch = [];
    }
  }
  if (batch.length > 0) yield batch;
}

/** All string values in a JSON value, depth first. */
export function stringsOf(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) stringsOf(v, out);
  else if (value && typeof value === "object") for (const v of Object.values(value)) stringsOf(v, out);
  return out;
}

function timestampOf(value: unknown): Date | undefined {
  if (!value || typeof value !== "object") return undefined;
  const o = value as Record<string, unknown>;
  const raw = o.timestamp ?? o.created_at ?? o.createdAt ?? o.time ?? o.ts;
  if (typeof raw === "string" || typeof raw === "number") {
    const d = new Date(typeof raw === "number" && raw < 1e12 ? raw * 1000 : raw);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return undefined;
}

const BLOCK = 1024 * 1024;

function jsonlChunk(line: string, locator: string): Chunk | undefined {
  if (line.trim() === "") return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { text: line, locator };
  }
  // Native JSON.parse is faster than scanning raw text (measured), and decodes escapes correctly.
  const chunk: Chunk = { text: typeof parsed === "string" ? parsed : stringsOf(parsed).join("\n"), locator };
  const ts = timestampOf(parsed);
  if (ts) chunk.timestamp = ts;
  return chunk;
}

/** Reads 1 MB blocks and splits lines itself: one await per block instead of one per line. */
async function* readJsonl(path: string): AsyncGenerator<Chunk[]> {
  const handle = await open(path, "r");
  const decoder = new StringDecoder("utf8");
  const buffer = Buffer.allocUnsafe(BLOCK);
  let rest = "";
  let n = 0;
  try {
    for (;;) {
      const { bytesRead } = await handle.read(buffer, 0, BLOCK, null);
      const text = rest + (bytesRead > 0 ? decoder.write(buffer.subarray(0, bytesRead)) : decoder.end());
      const lines = text.split("\n");
      rest = bytesRead > 0 ? (lines.pop() as string) : "";
      const batch: Chunk[] = [];
      for (const raw of lines) {
        n++;
        const chunk = jsonlChunk(raw.endsWith("\r") ? raw.slice(0, -1) : raw, `${path}:${n}`);
        if (chunk) batch.push(chunk);
      }
      if (batch.length > 0) yield batch;
      if (bytesRead === 0) return;
    }
  } finally {
    await handle.close();
  }
}

async function* readJson(path: string): AsyncGenerator<Chunk> {
  if (statSync(path).size > MAX_JSON_BYTES) {
    yield* readText(path);
    return;
  }
  const raw = readFileSync(path, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    yield* readText(path);
    return;
  }
  // Chat files are usually { messages: [...] } or an array of records; keep each record's timestamp.
  const records = Array.isArray(parsed) ? parsed : Array.isArray((parsed as { messages?: unknown })?.messages) ? (parsed as { messages: unknown[] }).messages : undefined;
  if (records) {
    for (let i = 0; i < records.length; i++) {
      const chunk: Chunk = { text: stringsOf(records[i]).join("\n"), locator: `${path}#${i}` };
      const ts = timestampOf(records[i]);
      if (ts) chunk.timestamp = ts;
      yield chunk;
    }
    const rest = Array.isArray(parsed) ? [] : stringsOf({ ...(parsed as object), messages: undefined });
    if (rest.length > 0) yield { text: rest.join("\n"), locator: path };
    return;
  }
  yield { text: stringsOf(parsed).join("\n"), locator: path };
}

/** Overlapping blocks of lines, so multi-line secrets (private keys) are seen whole. */
async function* readText(path: string): AsyncGenerator<Chunk> {
  const lines = createInterface({ input: createReadStream(path, { encoding: "utf8" }), crlfDelay: Infinity });
  let block: string[] = [];
  let first = 1;
  let n = 0;
  for await (const line of lines) {
    n++;
    block.push(line);
    if (block.length >= TEXT_BLOCK_LINES) {
      yield { text: block.join("\n"), locator: `${path}:${first}` };
      block = block.slice(-TEXT_OVERLAP_LINES);
      first = n - block.length + 1;
    }
  }
  if (block.length > 0) yield { text: block.join("\n"), locator: `${path}:${first}` };
}

/**
 * zsh extended history (": <epoch>:<duration>;command") gives every command its own time.
 * Multi-line commands continue on lines ending in a backslash; they stay with their command.
 */
async function* readZshHistory(path: string): AsyncGenerator<Chunk> {
  const lines = createInterface({ input: createReadStream(path, { encoding: "utf8" }), crlfDelay: Infinity });
  let n = 0;
  let current: { text: string[]; line: number; timestamp?: Date } | undefined;
  const flush = function* () {
    if (!current) return;
    const chunk: Chunk = { text: current.text.join("\n"), locator: `${path}:${current.line}` };
    if (current.timestamp) chunk.timestamp = current.timestamp;
    yield chunk;
  };
  for await (const line of lines) {
    n++;
    const m = /^: (\d{9,11}):\d+;(.*)$/.exec(line);
    if (m || !current) {
      yield* flush();
      current = { text: [m ? (m[2] as string) : line], line: n };
      if (m) current.timestamp = new Date(Number(m[1]) * 1000);
    } else current.text.push(line);
  }
  yield* flush();
}

async function* readSqlite(path: string): AsyncGenerator<Chunk> {
  const db = openSqlite(path, { readOnly: true });
  try {
    for (const { table, column, rowid, value } of db.textValues()) {
      let text = value;
      // Editors store chat state as JSON strings; decode so escaped characters are scanned correctly.
      if (value.startsWith("{") || value.startsWith("[")) {
        try {
          text = stringsOf(JSON.parse(value)).join("\n");
        } catch {
          // Not JSON after all: scan the raw text.
        }
      }
      yield { text, locator: `${path}#${table}/${rowid}/${column}` };
    }
  } finally {
    db.close();
  }
}
