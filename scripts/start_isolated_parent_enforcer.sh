#!/bin/sh
set -eu

if [ "${EVMD_CONFIRM_DISPOSABLE_SLOT6:-}" != "YES" ]; then
  printf '%s\n' \
    'refusing to start a chain; set EVMD_CONFIRM_DISPOSABLE_SLOT6=YES for the isolated dev runtime' >&2
  exit 2
fi

if [ "${EVMD_BYPASS_RESOURCE_GUARD:-}" != "YES" ]; then
  python3 scripts/check_live_runtime_guard.py
fi
python3 scripts/preflight_slot6.py >/dev/null

runtime_root=${EVMD_RUNTIME_ROOT:-./runtime/evmdc-signet}
profile=${EVMD_COLIMA_PROFILE:-x86}
enforcer_bin=${EVMD_ENFORCER_BIN:-"$runtime_root/target-enforcer/debug/bip300301_enforcer"}
mkdir -p "$runtime_root/parent" "$runtime_root/enforcer-native"

if [ ! -x "$enforcer_bin" ]; then
  printf '%s\n' "missing pinned enforcer binary: $enforcer_bin" >&2
  exit 1
fi

colima -p "$profile" start --activate=false
export DOCKER_CONTEXT="colima-$profile"
export EVMD_RUNTIME_ROOT="$runtime_root"
docker compose \
  -f infra/compose.drivechain-testnet.yml \
  -f infra/compose.drivechain-regtest.yml \
  up -d mainchain

for _attempt in 1 2 3 4 5 6 7 8 9 10; do
  if docker exec evmdc-v01-testnet-mainchain-1 \
    drivechain-cli -regtest -rpcport=38332 \
    -rpcuser=evmdc -rpcpassword=evmdc-local-only \
    getblockchaininfo >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
if ! docker exec evmdc-v01-testnet-mainchain-1 \
  drivechain-cli -regtest -rpcport=38332 \
  -rpcuser=evmdc -rpcpassword=evmdc-local-only \
  loadwallet evmdc-miner >/dev/null 2>&1; then
  docker exec evmdc-v01-testnet-mainchain-1 \
    drivechain-cli -regtest -rpcport=38332 \
    -rpcuser=evmdc -rpcpassword=evmdc-local-only \
    createwallet evmdc-miner >/dev/null 2>&1 || true
fi

exec "$enforcer_bin" \
  --data-dir="$runtime_root/enforcer-native" \
  --log-format=json \
  --log-level=info \
  --node-rpc-addr=127.0.0.1:39332 \
  --node-rpc-user=evmdc \
  --node-rpc-pass=evmdc-local-only \
  --node-zmq-addr-sequence=tcp://127.0.0.1:39000 \
  --p2p-broadcast-addr=127.0.0.1:39333 \
  --serve-grpc-addr=127.0.0.1:51051 \
  --serve-rpc-addr=127.0.0.1:18122 \
  --serve-json-rpc-addr=127.0.0.1:18123 \
  --enable-wallet \
  --enable-mempool \
  --wallet-auto-create \
  --wallet-sync-source=disabled
