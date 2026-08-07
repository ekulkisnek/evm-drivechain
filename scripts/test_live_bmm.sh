#!/bin/sh
set -eu

compose_file=${COMPOSE_FILE:-infra/compose.drivechain-testnet.yml}
evm_json=$(curl -fsS -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}' \
  http://127.0.0.1:18545)
evm_hash=$(printf '%s' "$evm_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["hash"][2:])')
evm_height=$(printf '%s' "$evm_json" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"]["number"], 16))')
parent_tip=$(docker compose -f "$compose_file" exec -T mainchain \
  drivechain-cli -signet -rpccookiefile=/data/signet/.cookie getbestblockhash)

request=$(sh scripts/grpc_call.sh WalletService/CreateBmmCriticalDataTransaction \
  "{\"sidechainId\":6,\"valueSats\":\"1000\",\"height\":$evm_height,\"criticalHash\":{\"hex\":\"$evm_hash\"},\"prevBytes\":{\"hex\":\"$parent_tip\"}}")
request_txid=$(printf '%s' "$request" | python3 -c 'import json,sys; print(json.load(sys.stdin)["txid"]["hex"])')

mined=$(COMPOSE_FILE="$compose_file" scripts/mine_testnet_block.sh)
parent_hash=$(printf '%s' "$mined" | python3 -c 'import json,sys; print(json.load(sys.stdin)["blockHash"]["hex"])')
info=$(sh scripts/grpc_call.sh ValidatorService/GetBlockInfo \
  "{\"blockHash\":{\"hex\":\"$parent_hash\"},\"sidechainId\":6}")
commitment=$(printf '%s' "$info" | python3 -c 'import json,sys; print(json.load(sys.stdin)["infos"][0]["blockInfo"]["bmmCommitment"]["hex"])')
test "$commitment" = "$evm_hash"

printf 'BMM verified: evm_height=%s evm_hash=%s request=%s parent=%s\n' \
  "$evm_height" "$evm_hash" "$request_txid" "$parent_hash"
