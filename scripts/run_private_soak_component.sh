#!/bin/sh
set -eu

ROOT=/Volumes/EVMDC-CS/evmdc-private-soak-v1
RUNNER_ROOT="$ROOT/runner"
case "${1:-}" in
  enforcer)
    exec /Volumes/EVMDC-CS/evmdc-enforcer-ctip-target/debug/bip300301_enforcer \
      --data-dir="$ROOT/enforcer" \
      --log-format=json --log-level=info --log-directory="$ROOT/logs" \
      --max-log-files=64 --max-log-file-size-mb=100 \
      --node-rpc-addr=127.0.0.1:59332 \
      --node-rpc-user=evmdc --node-rpc-pass=evmdc-local-only \
      --node-zmq-addr-sequence=tcp://127.0.0.1:59000 \
      --p2p-broadcast-addr=127.0.0.1:59333 \
      --serve-grpc-addr=127.0.0.1:62051 \
      --serve-rpc-addr=127.0.0.1:18232 \
      --serve-json-rpc-addr=127.0.0.1:18233 \
      --enable-wallet --enable-mempool --wallet-auto-create \
      --wallet-sync-source=disabled
    ;;
  node)
    export EVMD_PARENT_RPC_USER=evmdc
    export EVMD_PARENT_RPC_PASSWORD=evmdc-local-only
    exec /Volumes/EVMDC-CS/evmdc-rust193-withdrawal-target/release/evmdc-node \
      "$ROOT/config.json"
    ;;
  sampler)
    export EVMD_SOAK_PARENT_RPC_AUTH=evmdc:evmdc-local-only
    while :; do
      /usr/bin/python3 "$RUNNER_ROOT/private_soak.py" sample --root "$ROOT/soak-evidence"
      sleep 1
      /opt/homebrew/bin/grpcurl -plaintext \
        -import-path /Volumes/EVMDC-CS/evmdc-upstream-enforcer-233605d/cusf_sidechain_proto/proto \
        -proto cusf/mainchain/v1/wallet.proto \
        -d '{"blocks":1,"ackAllProposals":true}' \
        127.0.0.1:62051 cusf.mainchain.v1.WalletService/GenerateBlocks
      sleep 59
    done
    ;;
  *)
    echo "usage: $0 {enforcer|node|sampler}" >&2
    exit 64
    ;;
esac
