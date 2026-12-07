#!/usr/bin/env bash
#
# Capture real testnet `simulateTransaction` fixtures used by the test suite.
#
# It funds a throwaway testnet account (or two) via friendbot, reads the sequence
# from Horizon, builds an unsigned native-XLM SAC transfer envelope with the
# `build_native_transfer` example, calls the live Soroban RPC, and writes the
# envelope + response into tests/fixtures/.
#
# Requires: bash, curl, python3, a Rust toolchain. No secrets, no signing — the
# envelope is unsigned, which is all simulation needs.
#
# Usage:
#   fixtures/capture.sh self      # self-transfer of 1 stroop  -> testnet_native_self_transfer
#   fixtures/capture.sh pair      # A -> B transfer of 5 XLM    -> testnet_native_transfer
set -euo pipefail

cd "$(dirname "$0")/.."
RPC="https://soroban-testnet.stellar.org"
HORIZON="https://horizon-testnet.stellar.org"
FRIENDBOT="https://friendbot.stellar.org"
FIX="tests/fixtures"

TOOL=(cargo run --quiet --example build_native_transfer --)

rand32() { head -c 32 /dev/urandom | xxd -p | tr -d '\n'; }

fund() { curl -s "$FRIENDBOT/?addr=$1" > /dev/null; }

sequence() {
  curl -s "$HORIZON/accounts/$1" | python3 -c "import sys,json;print(json.load(sys.stdin)['sequence'])"
}

simulate() {
  local env="$1"
  local req
  req=$(python3 -c "import json,sys;print(json.dumps({'jsonrpc':'2.0','id':1,'method':'simulateTransaction','params':{'transaction':sys.argv[1]}}))" "$env")
  curl -s -X POST "$RPC" -H "Content-Type: application/json" -d "$req" | python3 -m json.tool
}

capture() {
  local name="$1" src="$2" dst="$3" amount="$4"
  local gsrc seq env
  gsrc=$("${TOOL[@]}" g "$src")
  echo "funding $gsrc ..."
  fund "$gsrc"
  [ "$src" != "$dst" ] && fund "$("${TOOL[@]}" g "$dst")"
  sleep 3
  seq=$(sequence "$gsrc")
  env=$("${TOOL[@]}" env "$src" "$dst" "$((seq + 1))" "$amount")
  printf '%s' "$env" > "$FIX/$name.envelope.txt"
  simulate "$env" > "$FIX/$name.response.json"
  echo "wrote $FIX/$name.{envelope.txt,response.json}"
}

case "${1:-}" in
  self) S=$(rand32); capture "testnet_native_self_transfer" "$S" "$S" 1 ;;
  pair) capture "testnet_native_transfer" "$(rand32)" "$(rand32)" 50000000 ;;
  *) echo "usage: $0 <self|pair>"; exit 2 ;;
esac
