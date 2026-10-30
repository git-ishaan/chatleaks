# Sources

Where chatleaks looks, and what was confirmed about each format (Phase 0, 2026-10-30, on macOS with current versions of each tool). Only folder listings, file names, JSON key names and SQLite table names were inspected to confirm formats: no contents.

Formats change between versions. If a tool moved its history, please open a "New or changed source" issue.

| Agent | Location (macOS · Linux · Windows) | Format | Confirmed |
|-------|-------------------------------------|--------|-----------|
| Claude Code | `~/.claude/projects/**/*.jsonl` | JSONL: one record per line with `type`, `timestamp`, `sessionId`, `cwd`, `message.content` | ✅ |
| Claude Code (config) | `~/.claude.json`, `~/.claude/settings.json`, `~/.claude/settings.local.json` | JSON (MCP `env` blocks) | ✅ |
| Codex CLI | `$CODEX_HOME` or `~/.codex`: `sessions/**/*.jsonl`, `archived_sessions/**/*.jsonl`, `history.jsonl`, `config.toml` | JSONL with `timestamp`, `type`, `payload`; history lines with `ts` (seconds) | ✅ |
| Cursor | `…/Cursor/User/workspaceStorage/*/state.vscdb`, `…/Cursor/User/globalStorage/state.vscdb` (`~/Library/Application Support` · `~/.config` · `%APPDATA%`) | SQLite, tables `ItemTable` and `cursorDiskKV`, chat state as JSON stored in BLOB values | ✅ |
| Copilot Chat (VS Code) | `…/Code/User/workspaceStorage/*/chatSessions/*.jsonl` (and `chatEditingSessions`, `GitHub.copilot-chat`), `…/Code/User/globalStorage/emptyWindowChatSessions`; also `Code - Insiders` | **JSONL** in current VS Code (the PRD expected JSON; both are read) | ✅ |
| Gemini CLI | `~/.gemini/tmp/<project-hash>/chats/session-*.json`, `~/.gemini/tmp/<hash>/logs.json` | JSON with a `messages` array | ✅ |
| Windsurf | `~/.codeium/windsurf/**` (`.json`, `.jsonl`, `.md`, `.txt`) | varies | ⚠️ not installed on the test machine; read generically |
| Aider | `.aider.chat.history.md`, `.aider.input.history` in the current folder, its parents, and project folders under home (depth 4, 1.5 s budget) | Markdown / text | ✅ format from Aider's docs |
| MCP configs | `./.mcp.json`, `~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.gemini/settings.json`, VS Code `User/mcp.json`, Claude Desktop `claude_desktop_config.json` | JSON | ✅ (Claude Desktop) |
| Shell history | `$HISTFILE`, `~/.zsh_history`, `~/.bash_history`, `~/.local/share/fish/fish_history`, PowerShell `PSReadLine/ConsoleHost_history.txt` | text; zsh extended history (`: <epoch>:<n>;cmd`) gives each command a timestamp | ✅ zsh |

## Never read: credential stores

Tools keep their own login on disk on purpose. Those files are credential stores, not leaks, and reporting them would only teach people to ignore the tool:

`~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, `~/.gemini/google_accounts.json`, and any `credentials.json` / `mcp-oauth-tokens.json` inside the scanned folders.

Rule-definition files (`gitleaks.toml`, `gitleaks.json`) are skipped too: they contain the detection patterns themselves.

## Skipped content

- Strings longer than 256 KB with no whitespace (base64 images, minified bundles).
- SQLite values larger than 50 MB, `WITHOUT ROWID` tables and virtual tables.
- Files that can't be read are listed as errors, never guessed at.

## Assumptions still to verify on more machines

- Linux and Windows locations follow each tool's documented user-data folders; they are exercised by the test suite with synthetic layouts, and CI runs on all three systems, but real histories on Linux and Windows haven't been inspected yet.
- Redacting a Claude Code or Codex transcript keeps the file valid JSONL (tested). Resuming such a session shows the `[REDACTED:…]` marker where the value was; full resume behavior with each agent's latest version should be re-checked before each release.
