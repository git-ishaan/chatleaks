import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { hashOf } from "./findings.js";
import type { Finding } from "./model.js";

/**
 * A finding the user reviewed and marked as not a leak (a demo key, a test fixture). Stored by the full
 * sha256 of the value, so a different secret that happens to share the 6-character id is never hidden.
 */
export interface IgnoredEntry {
  hash: string;
  id: string;
  type: string;
  masked: string;
  ignoredAt: string;
}

const fileOf = (stateDir: string) => join(stateDir, "ignored.json");

export function loadIgnored(stateDir: string): IgnoredEntry[] {
  const p = fileOf(stateDir);
  if (!existsSync(p)) return [];
  try {
    return JSON.parse(readFileSync(p, "utf8")) as IgnoredEntry[];
  } catch {
    return [];
  }
}

export function saveIgnored(stateDir: string, entries: IgnoredEntry[]): void {
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(fileOf(stateDir), `${JSON.stringify(entries, null, 2)}\n`);
}

export const ignoredHashes = (stateDir: string) => new Set(loadIgnored(stateDir).map((e) => e.hash));

export function entryFor(f: Finding, now = new Date()): IgnoredEntry {
  return { hash: hashOf(f.secret), id: f.id, type: f.type, masked: f.masked, ignoredAt: now.toISOString() };
}
