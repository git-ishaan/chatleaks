# Contributing to chatleaks

Thanks for helping. New sources (agents) and new verifiers are the most useful contributions.

**Never put a real secret in an issue, a pull request, a test or a fixture.** Tests build fake secrets at runtime (`test/helpers.ts`), so the repository never contains a credential-shaped string.

## Setup

Requires Node.js 22.13 or newer.

```bash
git clone https://github.com/git-ishaan/chatleaks.git
cd chatleaks
npm install                 # installs and builds
npm test                    # builds, then runs the tests
bash scripts/examples.sh    # every documented command, against a fake home folder
npm run bench -- 1024       # 1 GB scan benchmark
```

## Project layout

```
src/sources.ts     where each agent keeps history, per OS (folder listings only)
src/readers.ts     JSONL, JSON, text, zsh history and SQLite readers
src/rules/         gitleaks rules (generated) + chatleaks' own, keyword index
src/detect.ts      runs the rules: secret group, entropy, allowlists
src/findings.ts    merge by SHA-256, mask, type names
src/scan.ts        discovery → read → detect, with worker threads for large scans
src/verify.ts      read-only provider checks, AWS SigV4, rotate links
src/redact.ts      backup, redaction per format, restore
src/guard.ts       Claude Code hook install/uninstall/check
src/watch.ts       watch mode and notifications
src/card.ts        share card (counts only)
src/report.ts      terminal and JSON output
src/cli.ts         commands and flags
vendor/gitleaks/   gitleaks.toml, its LICENSE and the commit it came from
```

## Adding a source

1. Find where the tool stores history on macOS, Linux and Windows. Confirm the format by looking at key names only, never contents.
2. Add it to `discover()` in `src/sources.ts` and to `AGENTS` in `src/model.ts`.
3. Add a file in that format with fake secrets to `buildHome()` in `test/helpers.ts`, and assertions in `test/sources.test.ts`.
4. Document it in `docs/sources.md` and the README table.

## Adding a verifier

1. Use only a documented, **read-only** endpoint of the provider that issues the secret, and add it to `checkFor()` in `src/verify.ts`.
2. Map the response to `live`, `live-restricted`, `dead` or `unknown`. When unsure, it's `unknown`.
3. Add it to the mocked test in `test/verify.test.ts` (exact URL and headers), and to the tables in the README and guide.

## Updating rules

Replace `vendor/gitleaks/gitleaks.toml` (and `COMMIT`) with a newer gitleaks release, then `npm run rules`. Every rule must still compile; CI checks the generated file is current.

## Rules for changes

- No new network calls, ever, outside `--verify`.
- No secret value in any output, log, cache or error message. The tests check this.
- Anything that changes a user's file must be backed up first and be undoable.
- New dependencies need a reason in the pull request.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.
