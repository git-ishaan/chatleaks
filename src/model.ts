/** Agents and other places chatleaks knows how to read. */
export const AGENTS = ["claude-code", "codex", "cursor", "copilot", "gemini", "windsurf", "aider", "mcp-config", "shell", "file"] as const;
export type Agent = (typeof AGENTS)[number];

export const AGENT_NAMES: Record<Agent, string> = {
  "claude-code": "Claude Code",
  codex: "Codex",
  cursor: "Cursor",
  copilot: "Copilot Chat",
  gemini: "Gemini CLI",
  windsurf: "Windsurf",
  aider: "Aider",
  "mcp-config": "MCP config",
  shell: "Shell history",
  file: "Other files",
};

/**
 * How a file is stored, which decides how it's read and how it's redacted.
 * - jsonl / json: parsed, every string value scanned; redacted by rewriting the value in place
 * - text:         scanned as is (Markdown, shell history, TOML)
 * - sqlite:       every text value of every table scanned; redacted row by row
 */
export type Format = "jsonl" | "json" | "text" | "sqlite";

/** One file to scan. */
export interface SourceFile {
  agent: Agent;
  path: string;
  format: Format;
}

/** A piece of text from a source, with where it came from. */
export interface Chunk {
  text: string;
  /** Human-readable location: "file:line" or "file#table/rowid". */
  locator: string;
  /** When this text was written, if the source records it. */
  timestamp?: Date;
}

/** A secret found once in one place. Holds the real value: never print or log it. */
export interface Match {
  ruleId: string;
  secret: string;
  source: SourceFile;
  locator: string;
  timestamp?: Date;
  /** Text around the secret (unmasked), used only to pair AWS key ids with their secret keys. */
  context: string;
}

export type Status = "live" | "live-restricted" | "dead" | "unknown";

/** One distinct secret value, merged across every place it appears. */
export interface Finding {
  /** First 6 hex characters of sha256(value): safe to print, stable across runs. */
  id: string;
  ruleId: string;
  /** Human name for the secret type, e.g. "AWS access key". */
  type: string;
  /** The value. Never print it except through `--reveal` after confirmation. */
  secret: string;
  /** First 4 characters, then a mask. Safe to print. */
  masked: string;
  agents: Agent[];
  places: { agent: Agent; path: string; locator: string; format: Format }[];
  firstSeen?: Date;
  lastSeen?: Date;
  status?: Status;
  /** Why the status is what it is, e.g. "GET https://api.github.com/user → 200". */
  statusDetail?: string;
  /** For AWS access keys: the matching secret access key found nearby, if any. */
  pairedSecret?: string;
}

/** A problem with input, flags or environment. The CLI prints it and exits with code 2. */
export class UserError extends Error {
  override name = "UserError";
}
