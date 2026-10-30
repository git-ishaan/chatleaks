# Decisions

One line each: decision — reason — date.

- Detection rules converted from gitleaks (commit 5f6ec56cfa6f, MIT) into `src/rules/gitleaks.json` by `scripts/import-gitleaks.mjs`; CI checks the JSON matches the vendored TOML — the PRD asks for 150+ maintained rules; converting at build time keeps runtime dependency-free — 2026-10-30
- Go `(?i)` / `(?i:…)` modifiers make the whole JavaScript regex case-insensitive — JavaScript has no scoped modifiers on every supported Node; this can only widen a match, and entropy/allowlists still apply — 2026-10-30
- Added `aws-secret-access-key` (context-keyword rule) and `database-url` — needed to verify AWS keys and to report the Postgres URLs the PRD names; gitleaks doesn't cover either directly — 2026-10-30
- Aho-Corasick keyword index with a flat ASCII transition table — first version (Map per state) ran at 45 MB/s; the flat table doubled it to 97 MB/s — 2026-10-30
- Worker threads for scans over 64 MB — single-threaded 1 GB took 10.6 s (inside 15 s on fast hardware only); 8 workers take 2.2 s — 2026-10-30
- SQLite via built-in `node:sqlite` instead of sql.js — no 31 MB dependency, reads WAL databases, and supports a reliable lock check for redaction; requires Node 22.13+ — 2026-10-30
- Credential stores (`~/.codex/auth.json`, `~/.claude/.credentials.json`, `~/.gemini/oauth_creds.json`, …) are never scanned — they hold tools' own logins on purpose; reporting them would be noise (found in Phase 0) — 2026-10-30
- Copilot Chat sessions are read as JSONL — Phase 0 showed current VS Code writes `chatSessions/*.jsonl`, not JSON as the PRD expected — 2026-10-30
- Masking shows exactly 4 characters plus "…", whatever the length — the PRD's rule; nothing longer ever reaches output — 2026-10-30
- `--verify` is opt-in, never on by default — the PRD's default answer to its open question; network use must be explicit — 2026-10-30
- AWS keys are verified only with a secret key found next to them, via STS GetCallerIdentity with SigV4; the signer is tested against AWS's documented example — an access key id alone can't be checked — 2026-10-30
- Redaction replaces the value in the file's own bytes (raw, JSON-escaped and `\/` spellings), falling back to re-serializing a JSONL line only for unusual escapes — keeps formatting and key order; JSON validity is checked after writing — 2026-10-30
- SQLite values keep their storage class and are only rewritten if their bytes round-trip through UTF-8 — Cursor stores JSON in BLOBs; changing type or bytes could break it — 2026-10-30
- The "app is running" refusal applies only to files inside the real user folder; the database lock check applies everywhere — found when a running Cursor blocked redacting a test copy — 2026-10-30
- Restore removes a `-wal`/`-shm` file that didn't exist at backup time — SQLite would otherwise replay post-backup changes over the restored database — 2026-10-30
- Backups are created `0700`/`0600` — they necessarily contain the original secrets so that restore works — 2026-10-30
- Guard uninstall restores settings.json byte for byte when it's unchanged since install, otherwise removes only chatleaks' entry — meets "removes every change it made" without clobbering later user edits — 2026-10-30
- `guard check` lets a prompt through on its own errors — a bug in chatleaks must never block someone's work — 2026-10-30
- The card's headline "agents" count excludes shell history, MCP configs and other files — they're sources, not AI agents; the breakdown still lists them — 2026-10-30
- `fflate` advisory (via satori) accepted — it concerns malformed ZIP64 archives; satori only reads the bundled fonts, and the npm "fix" is a breaking downgrade of satori — 2026-10-30
- Rule-definition files (`gitleaks.toml`, the converted `gitleaks.json`) are never scanned — they contain the patterns themselves (the Bedrock short-lived rule is a literal prefix of real tokens); found by scanning this repository with chatleaks — 2026-10-30
- Suggested features SF1–SF6 not built — they need the owner's approval (S10) — 2026-10-30
