#!/bin/sh
set -eu

foundry_image='ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46'
rpc_http='http://host.docker.internal:18545'
rpc_ws='ws://host.docker.internal:18546'
# Public first account of Foundry's documented test mnemonic; never use it on
# any network carrying value.
test_key=${EVMDC_TEST_PRIVATE_KEY:-ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80}

docker run --rm -v "$PWD/e2e:/app" -w /app "$foundry_image" 'forge build' >/dev/null
deployment=$(docker run --rm -v "$PWD/e2e:/app" -w /app "$foundry_image" \
  "forge create src/CompatibilityProbe.sol:CompatibilityProbe --rpc-url $rpc_http --private-key $test_key --broadcast --json")
contract=$(printf '%s' "$deployment" | python3 -c 'import json,sys; print(json.load(sys.stdin)["deployedTo"])')

receipt=$(docker run --rm "$foundry_image" \
  "cast send $contract 'set(uint256)' 42 --rpc-url $rpc_http --private-key $test_key --json")
tx_hash=$(printf '%s' "$receipt" | python3 -c 'import json,sys; print(json.load(sys.stdin)["transactionHash"])')
status=$(printf '%s' "$receipt" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
test "$status" = '0x1'

value=$(docker run --rm "$foundry_image" "cast call $contract 'value()(uint256)' --rpc-url $rpc_http")
test "$value" = '42'
docker run --rm "$foundry_image" "cast estimate $contract 'set(uint256)' 43 --rpc-url $rpc_http" >/dev/null
docker run --rm "$foundry_image" "cast rpc --rpc-url $rpc_ws eth_blockNumber" >/dev/null

logs=$(curl -fsS -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"address\":\"$contract\",\"fromBlock\":\"0x0\",\"toBlock\":\"latest\"}]}" http://127.0.0.1:18545)
printf '%s' "$logs" | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["result"]) == 1'

trace=$(curl -fsS -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"debug_traceTransaction\",\"params\":[\"$tx_hash\",{\"tracer\":\"callTracer\"}]}" http://127.0.0.1:18545)
printf '%s' "$trace" | python3 -c 'import json,sys; result=json.load(sys.stdin)["result"]; assert result["type"] == "CALL" and int(result["gasUsed"], 16) > 0'

curl -fsS -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":3,"method":"eth_feeHistory","params":["0x5","latest",[25,50,75]]}' http://127.0.0.1:18545 \
  | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["result"]["baseFeePerGas"]) == 6'

printf 'EVM compatibility verified: contract=%s tx=%s value=42\n' "$contract" "$tx_hash"
