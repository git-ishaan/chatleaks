# Security policy

chatleaks handles secrets, so security reports get priority.

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private vulnerability reporting: on the repository, go to **Security → Report a vulnerability**. You'll get a reply within a week. Never include a real secret in a report.

## What chatleaks promises

- Secret values are never printed, logged or written anywhere except `--reveal` (after confirmation, in a terminal) and the backups `--redact` makes (needed for `restore`; created readable by the owner only).
- The only network requests are `--verify`'s, one per secret, to the documented read-only endpoint of the provider that issued it. Database URLs are never connected to.
- `--redact` and `guard` back up or record what they change, and can undo it.

A way to break any of these is a vulnerability. So is a redaction that corrupts a file or changes anything other than the secret.

## Scope

In scope: the CLI, the library API, the verification requests, redaction/restore, and the guard hook. Out of scope: the security of the AI tools whose files chatleaks reads.

## Supported versions

Security fixes are released for the latest minor version.
