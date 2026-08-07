#!/bin/sh
set -eu

method=${1:?usage: grpc_call.sh Service/Method [json]}
data=${2:-'{}'}
endpoint=${EVMD_ENFORCER_GRPC_ADDR:-127.0.0.1:51051}
proto_root=${EVMD_PROTO_ROOT:-work/upstream-proto/proto}
grpcurl_bin=${GRPCURL_BIN:-grpcurl}

case "$method" in
  ValidatorService/*) proto=cusf/mainchain/v1/validator.proto ;;
  WalletService/*) proto=cusf/mainchain/v1/wallet.proto ;;
  *) printf '%s\n' "unsupported stock-enforcer service: $method" >&2; exit 2 ;;
esac

exec "$grpcurl_bin" \
  -plaintext \
  -import-path "$proto_root" \
  -proto "$proto" \
  -d "$data" \
  "$endpoint" \
  "cusf.mainchain.v1.$method"
