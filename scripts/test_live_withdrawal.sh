#!/bin/sh
set -eu

compose_file=${COMPOSE_FILE:-infra/compose.drivechain-testnet.yml}
payout_sats=${PAYOUT_SATS:-25000}
fee_sats=${FEE_SATS:-1000}

ctip_before=$(sh scripts/grpc_call.sh ValidatorService/GetCtip '{"sidechainNumber": 6}')
value_before=$(printf '%s' "$ctip_before" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ctip"]["value"])')
sequence_before=$(printf '%s' "$ctip_before" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ctip"]["sequenceNumber"])')

address=$(docker compose -f "$compose_file" exec -T mainchain drivechain-cli -signet \
  -rpccookiefile=/data/signet/.cookie -rpcwallet=signet-miner getnewaddress)
script=$(docker compose -f "$compose_file" exec -T mainchain drivechain-cli -signet \
  -rpccookiefile=/data/signet/.cookie -rpcwallet=signet-miner getaddressinfo "$address" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["scriptPubKey"])')
bundle=$(python3 scripts/construct_blinded_m6.py --fee-sats "$fee_sats" --payout-sats "$payout_sats" --payout-script "$script")
m6id=$(printf '%s' "$bundle" | python3 -c 'import json,sys; print(json.load(sys.stdin)["m6id"])')
m6_consensus=$(printf '%s' "$m6id" | python3 -c 'import sys; print(bytes.fromhex(sys.stdin.read().strip())[::-1].hex())')
transaction=$(printf '%s' "$bundle" | python3 -c 'import json,sys; print(json.load(sys.stdin)["transaction_base64"])')

sh scripts/grpc_call.sh WalletService/BroadcastWithdrawalBundle \
  "{\"sidechainId\":6,\"transaction\":\"$transaction\"}" >/dev/null

succeeded=false
attempt=1
while [ "$attempt" -le 12 ]; do
  mined=$(COMPOSE_FILE="$compose_file" scripts/mine_testnet_block.sh)
  parent_hash=$(printf '%s' "$mined" | python3 -c 'import json,sys; print(json.load(sys.stdin)["blockHash"]["hex"])')
  info=$(sh scripts/grpc_call.sh ValidatorService/GetBlockInfo \
    "{\"blockHash\":{\"hex\":\"$parent_hash\"},\"sidechainId\":6}")
  if printf '%s' "$info" | python3 -c "import json,sys; d=json.load(sys.stdin); assert any(e.get('withdrawalBundle',{}).get('m6id',{}).get('hex')=='$m6_consensus' and 'succeeded' in e['withdrawalBundle']['event'] for e in d['infos'][0].get('blockInfo',{}).get('events',[]))" 2>/dev/null; then
    succeeded=true
    break
  fi
  attempt=$((attempt + 1))
done
test "$succeeded" = true

ctip_after=$(sh scripts/grpc_call.sh ValidatorService/GetCtip '{"sidechainNumber": 6}')
value_after=$(printf '%s' "$ctip_after" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ctip"]["value"])')
sequence_after=$(printf '%s' "$ctip_after" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ctip"]["sequenceNumber"])')
received=$(docker compose -f "$compose_file" exec -T mainchain drivechain-cli -signet \
  -rpccookiefile=/data/signet/.cookie -rpcwallet=signet-miner getreceivedbyaddress "$address" 0)

python3 -c "assert $value_before - $value_after == $payout_sats + $fee_sats"
python3 -c "assert $sequence_after == $sequence_before + 1"
python3 -c "from decimal import Decimal; assert Decimal('$received') * 100000000 == $payout_sats"

if [ "${REORG_TEST:-1}" = 1 ]; then
  docker compose -f "$compose_file" exec -T mainchain drivechain-cli -signet \
    -rpccookiefile=/data/signet/.cookie invalidateblock "$parent_hash" >/dev/null
  poll=0
  while [ "$poll" -lt 20 ]; do
    reverted=$(sh scripts/grpc_call.sh ValidatorService/GetCtip \
      '{"sidechainNumber": 6}' 2>/dev/null || true)
    reverted_value=$(printf '%s' "$reverted" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ctip",{}).get("value",""))' 2>/dev/null || true)
    reverted_sequence=$(printf '%s' "$reverted" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ctip",{}).get("sequenceNumber",""))' 2>/dev/null || true)
    [ "$reverted_value" = "$value_before" ] && [ "$reverted_sequence" = "$sequence_before" ] && break
    sleep 1; poll=$((poll + 1))
  done
  test "$reverted_value" = "$value_before"
  test "$reverted_sequence" = "$sequence_before"

  docker compose -f "$compose_file" exec -T mainchain drivechain-cli -signet \
    -rpccookiefile=/data/signet/.cookie reconsiderblock "$parent_hash" >/dev/null
  poll=0
  while [ "$poll" -lt 20 ]; do
    restored=$(sh scripts/grpc_call.sh ValidatorService/GetCtip \
      '{"sidechainNumber": 6}' 2>/dev/null || true)
    restored_value=$(printf '%s' "$restored" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ctip",{}).get("value",""))' 2>/dev/null || true)
    restored_sequence=$(printf '%s' "$restored" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ctip",{}).get("sequenceNumber",""))' 2>/dev/null || true)
    [ "$restored_value" = "$value_after" ] && [ "$restored_sequence" = "$sequence_after" ] && break
    sleep 1; poll=$((poll + 1))
  done
  test "$restored_value" = "$value_after"
  test "$restored_sequence" = "$sequence_after"
fi

printf 'withdrawal verified: m6id=%s payout_sats=%s fee_sats=%s ctip=%s->%s sequence=%s->%s blocks=%s\n' \
  "$m6id" "$payout_sats" "$fee_sats" "$value_before" "$value_after" "$sequence_before" "$sequence_after" "$attempt"
