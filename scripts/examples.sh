#!/usr/bin/env bash
# Runs the commands documented in README.md and docs/guide.md against a fake home folder full of
# fake secrets. Every location chatleaks reads is pointed at that folder, so this never touches a real
# history. --verify is not run here: it would contact real provider APIs (it's covered by mocked tests).
set -euo pipefail
cd "$(dirname "$0")/.."

repo="$PWD"
bin="$repo/dist/src/bin.js"
paths="$(node scripts/fake-home.mjs)"
home="$(node -e 'process.stdout.write(JSON.parse(process.argv[1]).home)' "$paths")"
project="$(node -e 'process.stdout.write(JSON.parse(process.argv[1]).cwd)' "$paths")"
trap 'rm -rf "$home"' EXIT

export CHATLEAKS_HOME="$home" CHATLEAKS_STATE="$home/.chatleaks" CODEX_HOME="$home/.codex"
export XDG_CONFIG_HOME="$home/.config" APPDATA="$home/AppData/Roaming" NO_COLOR=1
unset HISTFILE
cd "$project"
chatleaks() { node "$bin" "$@"; }

expect() { # expect <exit code> <command...>
  local want=$1; shift
  set +e; "$@" > /dev/null 2>&1; local got=$?; set -e
  [ "$got" -eq "$want" ] || { echo "expected exit $want, got $got: $*"; exit 1; }
}

chatleaks --help > /dev/null
chatleaks --version
expect 1 chatleaks
expect 1 chatleaks --details
expect 1 chatleaks --agents claude-code,codex
expect 1 chatleaks --path "$project"
expect 1 chatleaks --quiet

set +e; json="$(chatleaks --json)"; set -e
printf '%s' "$json" | node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8")); if (r.findings.length !== 8) process.exit(1)'
set +e; counts="$(chatleaks --counts-only)"; set -e
printf '%s' "$counts" | node -e 'const r = JSON.parse(require("fs").readFileSync(0, "utf8")); if (r.secrets !== 8) process.exit(1)'

expect 1 chatleaks --card -o "$home/out/card.png"
[ -s "$home/out/card.png" ] && [ -s "$home/out/card.svg" ]

expect 2 chatleaks --redact < /dev/null      # no terminal: needs --yes
expect 0 chatleaks --redact --yes            # rescan proves nothing is left
expect 0 chatleaks
chatleaks restore
expect 1 chatleaks                           # everything is back

chatleaks guard install
chatleaks guard status | grep -q installed
fake_aws="$(node --input-type=module -e "import { fakeSecrets } from '$(node -e 'process.stdout.write(require("url").pathToFileURL(process.argv[1]).href)' "$repo/dist/test/helpers.js")'; process.stdout.write(fakeSecrets().aws)")"
[ -n "$fake_aws" ] || { echo "could not build the fake key"; exit 1; }
printf '{"prompt":"my key %s"}' "$fake_aws" > "$home/prompt.json"
expect 2 chatleaks guard check < "$home/prompt.json"
echo '{"prompt":"refactor the cart"}' > "$home/clean.json"
expect 0 chatleaks guard check < "$home/clean.json"
chatleaks guard uninstall

expect 1 chatleaks watch --once              # first check: everything is new
expect 0 chatleaks watch --once              # nothing new since

expect 2 chatleaks --nope
expect 2 chatleaks --agents vim
expect 2 chatleaks watch --every soon

echo "examples ok"
