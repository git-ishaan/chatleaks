# chatleaks usage guide

Everything you need to find, check and clean up secrets in your AI chat history. Read top to bottom the first time.

- [1. Install](#1-install)
- [2. Quick start](#2-quick-start)
- [3. Commands and flags](#3-commands-and-flags)
- [4. Checking which secrets still work](#4-checking-which-secrets-still-work)
- [5. Removing secrets from history](#5-removing-secrets-from-history)
- [6. Preventing new leaks (guard)](#6-preventing-new-leaks-guard)
- [7. Watch mode](#7-watch-mode)
- [8. Ignoring values you've checked](#8-ignoring-values-youve-checked)
- [9. Share card and team mode](#9-share-card-and-team-mode)
- [10. Troubleshooting](#10-troubleshooting)
- [11. FAQ](#11-faq)

## 1. Install

**Requirements:** Node.js 22.13 or newer (chatleaks reads Cursor's SQLite files with Node's built-in `node:sqlite`). Nothing else.

```bash
npm install -g chatleaks
chatleaks --version
```

Or run it once without installing: `npx chatleaks`.

## 2. Quick start

```bash
chatleaks
```

chatleaks looks in every known history location for Claude Code, Codex, Cursor, Copilot Chat, Gemini CLI, Windsurf, Aider, MCP configs and your shell history ([full list](sources.md)). It shows which sources it found and which it skipped and why ("Windsurf: not installed"), then one line per distinct secret:

| Column | Meaning |
|--------|---------|
| `ID` | First 6 characters of the value's SHA-256. Stable across runs; use it with `--reveal`. |
| `TYPE` | What kind of secret (AWS access key, GitHub token, Database URL…) |
| `VALUE` | The first 4 characters only. The full value is never printed. |
| `AGENT` | Where it was found; `+1` means more sources (see `--details`) |
| `LAST SEEN` | When it was last written (from the record's timestamp, or the file's last change) |
| `PLACES` | How many separate places hold it |
| `STATUS` | `? run --verify` until you check it |

A `Not shown` line counts what's left out of the table: local dev databases with default passwords (`postgres:postgres@localhost`, user = password), shown with `--include-local`, and values you marked with `chatleaks ignore`.

Then: `chatleaks --verify` to see which still work, rotate the live ones (links are printed), and `chatleaks --redact` to remove them from disk.

## 3. Commands and flags

```
chatleaks [options]                       scan
chatleaks restore [backup]                undo a --redact
chatleaks guard install|uninstall|status  block prompts with secrets (Claude Code)
chatleaks watch [--every 30m] [--once]    re-check and notify about new secrets
chatleaks ignore <id>... | --list | --remove <id>...
                                          stop reporting values you checked
```

### Scan

| Flag | What it does |
|------|--------------|
| `--agents <list>` | Only these sources: `claude-code`, `codex`, `cursor`, `copilot`, `gemini`, `windsurf`, `aider`, `mcp-config`, `shell` |
| `--path <path>` | Scan this file or folder instead of the known locations (repeatable). For exported chats, a project folder, a backup. |
| `--details` | List every place each secret appears (file and line, or database table and row) |
| `--include-local` | Also report database URLs on this machine (`localhost`, `127.0.0.1`) whose password is a default (`postgres`, `password`, `root`…) or equals the username. Hidden by default: they're local dev databases, not leaks. A local URL with a real password is always reported. |

### Actions

| Flag | What it does |
|------|--------------|
| `--verify` | Check which secrets still work. See [section 4](#4-checking-which-secrets-still-work). |
| `--redact` | Remove secrets from history files. See [section 5](#5-removing-secrets-from-history). |
| `-y, --yes` | Don't ask before `--redact` (required without a terminal) |
| `--card` | Write `chatleaks-card.png` and `.svg` with counts only |
| `-o, --out <path>` | Where `--card` writes |
| `--reveal <id>` | Show one full value, after you confirm, in a terminal only |

### Output

| Flag | What it does |
|------|--------------|
| `--json` | Full report as JSON, values masked. Format: [`schema/report.schema.json`](../schema/report.schema.json) |
| `--counts-only` | Numbers only: totals, per agent, per type. No values, no paths. |
| `-q, --quiet` | Only one line per secret |
| `--plain` / `--no-color` | ASCII output / no color (`NO_COLOR` works too) |
| `-h, --help`, `-v, --version` | Help and version |

**Exit codes:** `0` no secrets · `1` secrets found · `2` usage or runtime problem. (`guard check` uses `2` to block a prompt; see section 6.)

## 4. Checking which secrets still work

```bash
chatleaks --verify
```

For each secret with a documented read-only endpoint, chatleaks makes **one** request to the provider that issued it, and lists every request it made:

| Provider | Request | Result |
|----------|---------|--------|
| GitHub | `GET https://api.github.com/user` | 200 live · 401 dead |
| OpenAI | `GET https://api.openai.com/v1/models` | 200 live · 403 live, restricted · 401 dead |
| Anthropic | `GET https://api.anthropic.com/v1/models` | 200 live · 403 live, restricted · 401 dead |
| Slack | `POST https://slack.com/api/auth.test` | `ok: true` live · `invalid_auth` / `token_revoked` dead |
| Stripe | `GET https://api.stripe.com/v1/balance` | 200 live · 403 live, restricted · 401 dead |
| AWS | STS `GetCallerIdentity`, signed (SigV4) with the secret access key found next to the access key | 200 live · `InvalidClientTokenId` dead |

Rules: one request per secret, 5-second timeout, no retries, at most 4 at a time. Anything else (timeouts, other status codes) is `UNKNOWN`. The AWS secret key itself is never sent, only a signature made with it. **Database URLs are never connected to**, and types without a read-only check stay `UNKNOWN` with a reason.

Live secrets get a **Rotate these now** list with a direct link to where each is revoked. Rotate first, then redact: redacting removes the local copy, but the AI provider already received the value.

## 5. Removing secrets from history

```bash
chatleaks --redact
```

1. **Preview.** Every file that will change, and each secret in it, with its replacement: `[REDACTED:<type>:<id>]`.
2. **Confirm.** chatleaks asks before changing anything. In scripts, add `--yes`.
3. **Backup.** Every file is copied to `~/.chatleaks/backups/<timestamp>/` first (with a manifest that holds no values). The folder is readable by your user only.
4. **Rewrite.** JSONL and JSON stay valid (checked after writing). SQLite values keep their storage type, so the editor can still read them. A file that can't be changed safely is skipped with the reason; the others still go ahead.
5. **Rescan.** The changed files are scanned again, and the result is printed.

Undo with:

```bash
chatleaks restore                # the latest backup
chatleaks restore 2026-10-30T13  # a specific one (start of its name; the latest match wins)
```

Restore copies every file back byte for byte.

**Cursor:** quit Cursor before redacting or restoring. chatleaks refuses while Cursor is running (it keeps `state.vscdb` open and would overwrite the change) or while any program holds the database lock.

**Old sessions:** resuming a redacted Claude Code or Codex session shows the marker instead of the value. That's the point, but it's worth knowing.

## 6. Preventing new leaks (guard)

```bash
chatleaks guard install
```

Adds a `UserPromptSubmit` hook to `~/.claude/settings.json`. Before Claude Code sends a prompt, the hook runs `chatleaks guard check`; if the prompt contains a secret, the prompt is blocked and you see:

```
chatleaks blocked this prompt: it contains a secret: AWS access key (AKIA…).
Remove it and refer to it by name instead (for example an environment variable). If it was ever sent, rotate it.
```

- Your existing settings and hooks are kept; installing twice changes nothing.
- `chatleaks guard uninstall` removes it. If you haven't edited `settings.json` since, it's restored byte for byte (or removed, if install created it); otherwise only chatleaks' entry is removed.
- `chatleaks guard status` shows whether it's installed.
- If the hook itself fails for any reason, it lets the prompt through rather than blocking your work.

Other agents (Codex, Cursor, Copilot, Gemini CLI, Windsurf, Aider) don't offer a prompt hook chatleaks can use. Use [watch mode](#7-watch-mode) for them.

## 7. Watch mode

```bash
chatleaks watch               # check every 30 minutes, notify about new secrets
chatleaks watch --every 2h
chatleaks watch --once        # one check, for cron / launchd / Task Scheduler
```

Notifications contain counts only ("2 new secrets in AI chat history. Run chatleaks to see them."). On macOS they use Notification Center, on Linux `notify-send`, on Windows a tray balloon. What's already been reported is remembered as finding ids (hash prefixes, never values) in `~/.chatleaks/watch-seen.json`.

A cron example (every hour):

```cron
0 * * * * /usr/local/bin/chatleaks watch --once
```

## 8. Ignoring values you've checked

Some findings are real-looking values that aren't secrets: a demo key in docs, a test fixture. Mark them once and they stop appearing:

```bash
chatleaks ignore 7ccab3 f7102d     # ids from the first column
chatleaks ignore --list            # what's ignored, with type and masked value
chatleaks ignore --remove 7ccab3   # report it again
```

Ignored values aren't reported, verified, redacted or counted in the exit code, the card or `--counts-only`, and watch mode doesn't notify about them. They're stored in `~/.chatleaks/ignored.json` by the full SHA-256 of the value (not the 6-character id), so a different secret can never be hidden by accident. If you found the value with `--path` or `--agents`, pass the same flags to `ignore`.

## 9. Share card and team mode

```bash
chatleaks --card              # chatleaks-card.png + .svg
chatleaks --verify --card     # include "still live"
```

The card has counts only: secrets found, still live (with `--verify`), agents, and a per-source breakdown. No values, no paths, no project names, by construction.

For onboarding/offboarding checklists:

```bash
chatleaks --counts-only
```

```json
{ "version": "0.1.0", "secrets": 8, "places": 11, "live": null, "byAgent": { "claude-code": 4 }, "byType": { "GitHub token": 1 } }
```

## 10. Troubleshooting

| Message | Cause and fix |
|---------|---------------|
| `Cursor is running. Quit it first` | Quit Cursor completely (not just the window), then run `--redact` or `restore` again. |
| `The database is locked by another program` | Another program has the SQLite file open for writing. Close editors and try again. |
| `--redact needs confirmation, but there's no terminal to ask` | Add `--yes` in scripts. |
| `--reveal needs a terminal to confirm` | Run it in an interactive terminal; it's never available to scripts. |
| `Unknown agent "x"` | Use one of the names in `chatleaks --help`. |
| `~/.claude/settings.json isn't valid JSON, so chatleaks won't touch it` | Fix the file (or let Claude Code rewrite it), then `guard install` again. |
| `couldn't read <file>` | The file couldn't be opened (permissions, or it's being written). Everything else was still scanned. |
| A source shows `not installed` but you use it | Its history may be in a custom location. Scan it with `--path`, and please open a "New or changed source" issue. |
| A finding isn't a secret | Hide it with `chatleaks ignore <id>`, and please open a false-positive issue with the masked value's type and a description of the text around it (never the value). |

## 11. FAQ

**Does chatleaks upload anything?** No. Scanning, redaction and the card are offline. Only `--verify` makes network requests, one per key, to the provider that issued it, and they're all listed.

**Why are some secrets "UNKNOWN"?** There's no read-only way to check them (database URLs, many generic tokens), or the check timed out. Treat unknown as live.

**Does redacting make me safe?** It removes the copy on your disk. The value was already sent to the AI provider, so **rotate live keys first**.

**Why isn't `~/.codex/auth.json` reported?** It's where Codex stores its own login on purpose. Credential stores aren't leaks ([list](sources.md#never-read-credential-stores)).

**How fast is it?** About 1 GB of history in 2 seconds on a 14-core M4 Pro laptop (worker threads), and 1 GB in about 13–14 seconds on GitHub's 2-vCPU Linux runner, where CI checks it stays under 15 seconds.

**Which rules does it use?** 221 rules converted from [gitleaks](https://github.com/gitleaks/gitleaks) (MIT; see NOTICE), plus AWS secret access keys and database URLs with passwords. `npm run rules` regenerates them from the vendored gitleaks file.

**Can I use it as a library?** Yes: `import { scan, verifyFindings, planRedaction, applyRedaction } from "chatleaks"`.
