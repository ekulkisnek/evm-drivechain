#!/bin/sh
set -eu

compose_file=${COMPOSE_FILE:-infra/compose.drivechain-testnet.yml}
expected_chain_id=0x539
expected_slot=6
expected_deposit=28503a5038998984dca946d1fc8751d4f9c489a0a823bf4f0480a96e50422ffe

python3 scripts/preflight_slot6.py --check-ports=running

rpc_result=$(curl -fsS -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
  http://127.0.0.1:18545)
printf '%s' "$rpc_result" | grep -q "\"result\":\"$expected_chain_id\""

tip=$(sh scripts/grpc_call.sh ValidatorService/GetChainTip '{}')
tip_hash=$(printf '%s' "$tip" | sed -n 's/.*"hex": "\([0-9a-f]*\)".*/\1/p' | head -1)
test -n "$tip_hash"

sidechains=$(sh scripts/grpc_call.sh ValidatorService/GetSidechains '{}')
printf '%s' "$sidechains" | grep -q "\"sidechainNumber\": $expected_slot"

block=$(sh scripts/grpc_call.sh ValidatorService/GetBlockInfo \
  "{\"blockHash\":{\"hex\":\"$tip_hash\"},\"sidechainId\":$expected_slot,\"maxAncestors\":256}")
printf '%s' "$block" | grep -q "$expected_deposit"

printf '%s\n' "live testnet verified: chain_id=1337 slot=6 tip=$tip_hash deposit=$expected_deposit"
