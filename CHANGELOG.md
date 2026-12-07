# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- Scans Claude Code, Codex CLI, Cursor, Copilot Chat, Gemini CLI, Windsurf, Aider, MCP configs and zsh/bash/fish/PowerShell history on macOS, Linux and Windows; `--agents`, `--path`.
- 223 detection rules: 221 converted from gitleaks (MIT) plus AWS secret access keys and database URLs; keyword index and entropy checks; credential stores are never reported.
- Masked report (first 4 characters), deduplicated by SHA-256 with places, agents and first/last seen; `--details`, `--json` (with JSON schema), `--counts-only`, `--quiet`, `--plain`.
- `--verify`: one read-only call per secret to GitHub, OpenAI, Anthropic, Slack, Stripe or AWS STS (SigV4), with rotate links for live keys.
- `--redact` with preview, confirmation, owner-only backups, JSON validity checks, SQLite lock and app checks, and a rescan; `chatleaks restore`.
- `chatleaks guard install|uninstall|status|check`: Claude Code UserPromptSubmit hook that blocks prompts containing secrets.
- `chatleaks watch [--every] [--once]` with desktop notifications (counts only).
- `--card`: 1200×630 PNG/SVG share card with counts only.
- `--reveal <id>`: show one value after confirmation.
- `chatleaks ignore <id>... | --list | --remove <id>...`: stop reporting values you've checked, stored by full SHA-256 in `~/.chatleaks/ignored.json`.
- Local dev database URLs with default passwords (`postgres:postgres@localhost`) are hidden by default and counted on a `Not shown` line; `--include-local` shows them.
- Worker threads for large histories (1 GB in about 2 s on an M4 Pro), and keyword rules run only near their keywords (a real 306 MB history in 1.2 s).
