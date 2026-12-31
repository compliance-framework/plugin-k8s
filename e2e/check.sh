#!/usr/bin/env bash
# Runs the plugin of this checkout against the emulator in emulator/, and has the CCF plugin harness judge its calls.
#
#   e2e/check.sh collect OUT
#       collects everything once. Fails when a call breaks the Kubernetes specification, when an operation of the emulator's
#       scope is never read, or when a list is not read to its end.
#
# OUT is a folder for the reports. It must not have those of another run.
set -euo pipefail

if [ $# -ne 2 ] || [ "$1" != collect ]; then
  sed -n '4,8s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "$0")/.."

work=$(mktemp -d)
emulator=
# shellcheck disable=SC2329 # the trap calls it
finish() {
  if [ -n "$emulator" ]; then kill "$emulator" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap finish EXIT
go build -C emulator -o "$work/emulator" ./cmd
go build -o "$work/plugin" . # the test builds the plugin where go can't download modules

# The scenario many has more pods than a client gets with the usual limit, so one that asks for one page only is found.
"$work/emulator" --scenario many --listen 127.0.0.1:0 --creds-out "$work/creds.json" >"$work/log" 2>&1 &
emulator=$!
url=
for _ in $(seq 100); do
  url=$(grep -oE 'http://127\.0\.0\.1:[0-9]+' "$work/log" | head -n 1 || true)
  if [ -n "$url" ] && [ -s "$work/creds.json" ]; then break; fi
  sleep 0.1
done
if [ -z "$url" ] || [ ! -s "$work/creds.json" ]; then
  echo "the emulator did not start:" >&2
  cat "$work/log" >&2
  exit 3
fi
go -C emulator tool harness run --contract . --upstream "$url" --creds "$work/creds.json" --coverage read \
  --out "$out" -- go -C ../integration test -count=1 -v ./collect
