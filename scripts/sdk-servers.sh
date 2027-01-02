#!/usr/bin/env bash
# Scans a plain, correct server on each official SDK, over stdio and HTTP. Every one must
# get PASS: its author cannot change what the SDK does, so a finding here would be false.
# Usage: scripts/sdk-servers.sh <folder>   (the SDKs are installed there unless they already are)
set -u
cd "$(dirname "$0")/.."
mkdir -p "${1:?usage: sdk-servers.sh <folder>}"; W=$(cd "$1" && pwd)
go build -o bin/ ./cmd/mcpfuzz || exit 3
bin=bin/mcpfuzz; [ -x bin/mcpfuzz.exe ] && bin=bin/mcpfuzz.exe

[ -d "$W/js1/node_modules" ] || npm install --silent --prefix "$W/js1" @modelcontextprotocol/sdk@1.32.2 zod@3 express@5 || exit 3
[ -d "$W/js2/node_modules" ] || npm install --silent --prefix "$W/js2" @modelcontextprotocol/server@2.4.0 @modelcontextprotocol/node@2.1.2 zod@4 || exit 3
for v in 1.30.0 2.3.0; do
  [ -n "$(ls "$W/py${v%%.*}"/*/python* 2>/dev/null)" ] && continue
  python -m venv "$W/py${v%%.*}" && "$(ls "$W/py${v%%.*}"/*/python* | head -n1)" -m pip install --quiet "mcp==$v" || exit 3
done
cp testservers/sdk/js1.mjs "$W/js1/"; cp testservers/sdk/js2.mjs "$W/js2/"

failed=0; port=38500
check() { # name, command...
  local name=$1; shift
  "$bin" --start-timeout 90s -- "$@" > "$W/$name.txt" 2>&1; result "$name stdio" $? "$W/$name.txt"
  port=$((port + 1))
  "$@" "$port" > "$W/$name.log" 2>&1 & local pid=$!
  for _ in $(seq 90); do curl -s -o "$W/null" --max-time 1 "http://127.0.0.1:$port/mcp" && break; sleep 1; done
  "$bin" "http://127.0.0.1:$port/mcp" > "$W/$name.txt" 2>&1; result "$name http" $? "$W/$name.txt"
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
}
result() {
  echo "$1: exit $2"
  [ "$2" -eq 0 ] || { cat "$3"; failed=1; }
}
check js1 node "$W/js1/js1.mjs"
check js2 node "$W/js2/js2.mjs"
for v in 1 2; do check "py$v" "$(ls "$W/py$v"/*/python* | head -n1)" testservers/sdk/py.py; done
exit $failed
