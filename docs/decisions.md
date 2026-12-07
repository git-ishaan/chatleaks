# Decisions

One line each: decision — reason — date.

- Detection rules converted from gitleaks (commit 5f6ec56cfa6f, MIT) into `src/rules/gitleaks.json` by `scripts/import-gitleaks.mjs`; CI checks the JSON matches the vendored TOML — the PRD asks for 150+ maintained rules; converting at build time keeps runtime dependency-free — 2026-10-30
- Go `(?i)`, `(?i:…)`, `(?-i:…)` and `(?s:…)` become plain groups with whole-pattern `i` / `s` flags; the importer fails on any other flag group — Node 22 has no scoped modifiers (CI caught `(?-i:` compiling on Node 26 only); every change can only widen a match — 2026-10-30
- Added `aws-secret-access-key` (context-keyword rule) and `database-url` — needed to verify AWS keys and to report the Postgres URLs the PRD names; gitleaks doesn't cover either directly — 2026-10-30
- Aho-Corasick keyword index with a flat ASCII transition table — first version (Map per state) ran at 45 MB/s; the flat table doubled it to 97 MB/s — 2026-10-30
- JSONL lines are parsed with native `JSON.parse`, not scanned as raw text — measured both: parsing is 117 vs 104 MB/s per core and 402 vs 289 MB/s on 4 workers — 2026-10-30
- The generic rule runs only in windows around its keyword hits (80 characters before, 260 after); a match touching a window edge re-runs the rule on the full text — it was 24% of scan time; a test checks results match a full-text run at window edges — 2026-10-30
- Allowlist stopwords always test the secret, regexes test their regexTarget (gitleaks semantics) — testing stopwords against the whole match silently disabled the generic rule ("token" is a stopword); caught by a test — 2026-10-30
- Values right after `sha1/256/384/512` + `:`/`-`/`=` are digests, not secrets (generic rule) — Docker digests, npm integrity hashes and certificate pins were the only false positives on the clean corpus — 2026-10-30
- Worker threads only on machines with 4+ cores (one per core, up to 8), for scans over 64 MB — GitHub's runner has 2 vCPUs, where 2 workers measured slower (60 MB/s) than the main thread alone (72 MB/s) — 2026-10-30
- JSONL is read in 1 MB blocks with manual line splitting and handed over in batches — one await per block instead of per line: 126 → 141 MB/s per core; a test covers block boundaries, multi-byte characters, CRLF and lines longer than a block — 2026-10-30
- Keyword table entries encode the next row offset with a has-output flag in the sign, and upper-case letters share lower-case transitions — removes a multiply, a lookup and two branches per character: 211 → 262 MB/s — 2026-10-30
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
- `fflate` advisory (via satori) fixed by upgrading satori to 0.64.3, which pulls fflate 0.7.5; tests and the card render unchanged — 2026-12-07 (was accepted on 2026-10-30, when the only fix was a satori downgrade)
- Rule-definition files (`gitleaks.toml`, the converted `gitleaks.json`) are never scanned — they contain the patterns themselves (the Bedrock short-lived rule is a literal prefix of real tokens); found by scanning this repository with chatleaks — 2026-10-30
- Suggested features SF1–SF6 not built — they need the owner's approval (S10) — 2026-10-30
- All 101 gitleaks "keyword = value" rules (regex starting `[\w.-]{0,50}?(?:`) run only in windows around their keywords, not just generic-api-key, and a cut at a window's start no longer forces a full rescan (the prefix is optional, no lookbehind) — the first scan of real history took 102 s for 288 MB, almost all of it okta/sumologic rules over 1 MB tool outputs; now 1.3 s with identical findings — 2026-12-07
- Cursor's `cursorAuth/*` rows in state.vscdb are skipped, like other credential stores — the first real scan reported Cursor's own login token; it isn't a leak and redacting it would log the user out — 2026-12-07
- gitleaks' short-lived Bedrock rule is overridden to capture the whole token (`RULE_OVERRIDES` in src/rules/extra.ts) — the upstream rule is only the fixed prefix, so every token was one finding and --redact left the rest of the token behind — 2026-12-07
- Not reported as secrets: values containing `EXAMPLE` (AWS docs), `your_`/`your-` placeholders, example passwords (`secret123`) in password rules, UUIDs and public keys in the generic rule, GitHub tokens inside longer strings, and `regex = '''` rule definitions — all 10 were false positives in the first real scan (21 findings) — 2026-12-07
- Local dev database URLs (localhost/127.0.0.1, password = username or a default like `postgres`) are hidden by default with a `Not shown` count, `--include-local` shows them — 8 of the first real scan's 21 findings were these; a local URL with a real password is still reported — 2026-12-07
- `chatleaks ignore` stores the full SHA-256 of each value in `~/.chatleaks/ignored.json`, not the 6-character id, so a different secret sharing an id is never hidden; ignored values are left out of everything (report, verify, redact, exit code, watch) — 2026-12-07
- `guard check` doesn't read the ignore list — blocking a prompt that contains an ignored value is the safe side; revisit if it annoys — 2026-12-07
