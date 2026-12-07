# chatleaks

**Find the secrets you pasted into AI coding chats, see which ones still work, and remove them. Everything runs on your machine.**

```bash
chatleaks
```

You paste a `.env` file into Claude Code to debug a deploy. Months later that AWS key still sits in a plain file under `~/.claude`, and it was sent to a model provider. chatleaks finds every secret like that across your AI tools and shell history, tells you which are still live, and helps you rotate and redact them.

```
chatleaks v0.1.0 · scanning AI chat history on this machine (nothing leaves it)

  Sources found   Claude Code (1 session) · Codex (1 session) · Cursor (1 workspace) · Copilot Chat (1 file) · Gemini CLI (1 file) · Aider (1 file) · MCP config (1 file) · Shell history (zsh)
  Skipped         Windsurf: not installed

  8 secrets found in 11 places

  ID      TYPE             VALUE  AGENT           LAST SEEN  PLACES  STATUS
  4513c2  GitHub token     ghp_…  Claude Code +1  Oct 30     2       ? run --verify
  ddf901  Stripe key       sk_l…  Claude Code +1  Oct 30     2       ? run --verify
  064e16  Database URL     post…  Cursor          Oct 30     1       ? run --verify
  8d0ee4  OpenAI key       sk-p…  Codex           Oct 20     1       ? run --verify
  72dea0  AWS access key   AKIA…  Claude Code +1  Oct 02     2       ? run --verify
  …

  Next:  chatleaks --verify   check which ones still work (read-only calls)
         chatleaks --redact   remove them from history (backup first)
         chatleaks --card     make a shareable card (counts only)
```

*(Real output on the test suite's fake home folder, shortened; the values are fake.)*

## What it gives you

- **Every AI tool in one command.** Claude Code, Codex, Cursor, Copilot Chat, Gemini CLI, Windsurf, Aider, MCP configs, and zsh/bash/fish/PowerShell history, on macOS, Linux and Windows.
- **Live vs dead.** `--verify` makes one documented, read-only call to the provider that issued each key, so a scary list becomes a short to-do list.
- **The full loop.** Find → verify → rotate (direct links) → redact (with backup and `restore`) → prevent (a Claude Code hook that blocks prompts with secrets).
- **Values never shown.** Output shows the first 4 characters only. `--reveal <id>` shows one value after you confirm, nowhere else.
- **Fast.** 223 detection rules (221 from [gitleaks](https://github.com/gitleaks/gitleaks), MIT, plus AWS secret keys and database URLs) behind a keyword index and worker threads: 1 GB of history in about 2 seconds on an M4 Pro laptop.

## Quick start

```bash
npm install -g chatleaks     # or run it once with: npx chatleaks
```

Requires Node.js 22.13 or newer.

```bash
chatleaks                # find secrets in your AI chat history
chatleaks --verify       # which still work? (read-only calls to each issuer)
chatleaks --redact       # remove them from history (shows a preview, makes a backup)
chatleaks guard install  # block future prompts that contain secrets (Claude Code)
```

The [usage guide](docs/guide.md) covers every flag, how verification works, redaction and restore, guard, watch mode and troubleshooting.

## Check which ones still work

```
  ID      TYPE             VALUE  AGENT           LAST SEEN  PLACES  STATUS
  4513c2  GitHub token     ghp_…  Claude Code +1  Oct 30     2       LIVE
  6f0d68  Slack bot token  xoxb…  Copilot Chat    Oct 30     1       DEAD
  064e16  Database URL     post…  Cursor          Oct 30     1       UNKNOWN
  8d0ee4  OpenAI key       sk-p…  Codex           Oct 20     1       DEAD
  72dea0  AWS access key   AKIA…  Claude Code +1  Oct 02     2       LIVE

  Checked with read-only calls (6)
  GET https://api.github.com/user → 200  LIVE  4513c2
  POST https://slack.com/api/auth.test → 200  DEAD  6f0d68
  GET https://api.openai.com/v1/models → 401  DEAD  8d0ee4
  POST https://sts.amazonaws.com/ → 200  LIVE  72dea0

  Rotate these now
  4513c2  GitHub token           https://github.com/settings/tokens
  72dea0  AWS access key         https://console.aws.amazon.com/iam/home#/security_credentials
```

*(Shortened real output; the provider answers came from the test suite's mocked network, because fake keys can't be checked for real.)*

| Provider | Call | Live when |
|----------|------|-----------|
| GitHub | `GET https://api.github.com/user` | 200 |
| OpenAI | `GET https://api.openai.com/v1/models` | 200 (403: live, restricted) |
| Anthropic | `GET https://api.anthropic.com/v1/models` | 200 (403: live, restricted) |
| Slack | `POST https://slack.com/api/auth.test` | `"ok": true` |
| Stripe | `GET https://api.stripe.com/v1/balance` | 200 (403: live, restricted) |
| AWS | STS `GetCallerIdentity` (signed with the secret key found next to the access key) | 200 |
| Database URLs | **never connected to** | always "unknown" |

One call per secret, 5-second timeout, no retries, at most 4 at a time, and every call is listed in the output. Nothing else is ever sent anywhere.

## Share card

`chatleaks --card` writes a PNG and SVG with **counts only**: no values, no paths, no project names.

<img src="docs/images/card.png" width="640" alt="Card: 8 secrets found, 5 still live, 6 agents; Claude Code 4, MCP config 1, Aider 1, Copilot Chat 1">

*(Made from the test suite's fake secrets.)*

## Privacy

- Scanning, reports, redaction and the card work **offline**. Nothing leaves your machine.
- The only network requests are `--verify`'s read-only calls, each to the provider that issued that key. They're opt-in and listed in the output.
- No telemetry. No accounts. Values are never printed, logged or cached; `--json` and backups' manifests hold masked values only.
- Backups (needed for `restore`) hold the originals, so they're created readable by your user only (`0700` / `0600`) in `~/.chatleaks/backups`.

## What it reads

| Agent | Where |
|-------|-------|
| Claude Code | `~/.claude/projects/**/*.jsonl`, `~/.claude.json`, `~/.claude/settings*.json` |
| Codex CLI | `~/.codex/sessions`, `archived_sessions`, `history.jsonl`, `config.toml` |
| Cursor | `state.vscdb` SQLite files in Cursor's user folder |
| Copilot Chat | VS Code `workspaceStorage/*/chatSessions` and the extension's storage |
| Gemini CLI | `~/.gemini/tmp/*/chats` and logs |
| Windsurf | `~/.codeium/windsurf` |
| Aider | `.aider.chat.history.md`, `.aider.input.history` in your projects |
| MCP configs | `.mcp.json`, Cursor/Windsurf/Gemini/VS Code MCP configs, Claude Desktop config |
| Shell | `~/.zsh_history`, `~/.bash_history`, fish, PowerShell |

Credential stores that tools use for their own login (`~/.codex/auth.json`, `~/.claude/.credentials.json`, `~/.gemini/oauth_creds.json`) are deliberately **not** reported. Full details, per OS, are in [docs/sources.md](docs/sources.md). Scan anything else (exported chats, a folder) with `--path`.

## Configuration

None needed. Useful flags:

| Flag | What it does |
|------|--------------|
| `--agents claude-code,cursor` | Only some sources |
| `--path <file or folder>` | Scan exported chats or any folder instead |
| `--details` | List every place each secret appears |
| `--include-local` | Also show local dev databases with default passwords (hidden by default) |
| `chatleaks ignore <id>` | Stop reporting a value you checked (a demo key, a fixture); `--list`, `--remove` |
| `--json` / `--counts-only` | Machine-readable report (masked) / numbers only for team checklists |
| `--reveal <id>` | Show one full value after confirming |

## How it works

1. **Discover.** Known history locations for each agent on your OS (folder listings only).
2. **Read.** JSONL and JSON are parsed so escaped text is read correctly; SQLite databases are opened read-only with Node's built-in `node:sqlite`; text is streamed. Multi-GB histories never sit in memory at once.
3. **Detect.** A keyword index (Aho-Corasick) picks which of the 223 rules can match each piece of text, then each rule's regex, entropy threshold and allowlists run. Placeholders like `user:password@localhost` and documented example keys are ignored.
4. **Merge.** Sightings of the same value (by SHA-256) become one finding with every place, agent and date.
5. **Act.** Verify, redact (backup → rewrite → validate → rescan), restore, guard.

## Compared with alternatives

| | chatleaks | [agentscrub](https://pypi.org/project/agentscrub/) | [CitrusGlaze Scan](https://pypi.org/project/citrusglaze-scan/) | [claude-vault](https://github.com/ellyseum/claude-vault) | gitleaks / trufflehog |
|---|---|---|---|---|---|
| Runs with `npx` / Node | ✅ | ❌ Python | ❌ Python | plugin | ❌ Go binary |
| Many agents + shell history | ✅ | agent logs | counts | Claude Code only | ❌ don't know agent formats |
| Live vs dead check | ✅ | ❌ | ❌ | ❌ | trufflehog: ✅ |
| Redact with backup + restore | ✅ | ✅ redacts | ❌ | keeps keys out | ❌ |
| Blocks new leaks | ✅ Claude Code hook | ❌ | ❌ | ✅ | ❌ |

Competitor details are from their own descriptions; corrections welcome.

## Contributing

New agent sources and new verifiers are the best first contributions; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Detection rules derived from gitleaks, MIT, see [NOTICE](NOTICE).
