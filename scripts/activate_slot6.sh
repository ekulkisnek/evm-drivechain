#!/bin/sh
set -eu

if [ "${EVMD_CONFIRM_DISPOSABLE_SLOT6:-}" != "YES" ]; then
  printf '%s\n' \
    'refusing to mutate a parent chain; set EVMD_CONFIRM_DISPOSABLE_SLOT6=YES for the isolated dev runtime' >&2
  exit 2
fi

# Full isolation preflight is for local testnet compose. Live public SIGNET uses
# compose.drivechain-drynet.yml + EVMD_LIVE_SIGNET=1 (port check only).
if [ "${EVMD_LIVE_SIGNET:-}" = "1" ]; then
  EVMD_PARENT_RPC_ADDR=${EVMD_PARENT_RPC_ADDR:-127.0.0.1:39332} \
  EVMD_ENFORCER_GRPC_ADDR=${EVMD_ENFORCER_GRPC_ADDR:-127.0.0.1:51051} \
  python3 - <<'PY'
import os
import socket, sys
endpoints = []
for name in ("EVMD_PARENT_RPC_ADDR", "EVMD_ENFORCER_GRPC_ADDR"):
    value = os.environ[name]
    host, separator, port = value.rpartition(":")
    if not separator or not host:
        print(f"invalid {name}: {value}", file=sys.stderr)
        sys.exit(1)
    endpoints.append((host, int(port)))
for host, port in endpoints:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        if s.connect_ex((host, port)) != 0:
            print(f"expected runtime port is not listening: {host}:{port}", file=sys.stderr)
            sys.exit(1)
print("live-signet port check ok")
PY
else
  python3 scripts/preflight_slot6.py --check-ports base-running >/dev/null
fi

if sh scripts/grpc_call.sh ValidatorService/GetSidechains '{}' | python3 -c '
import json, sys
value = json.load(sys.stdin)
assert any(item.get("sidechainNumber") == 6 for item in value.get("sidechains", []))
' 2>/dev/null; then
  printf '%s\n' 'slot 6 is already active'
  exit 0
fi

request=$(python3 - <<'PY'
import json
proposal = json.load(open("manifests/sidechain-proposal-slot6-v1.json", encoding="utf-8"))
print(json.dumps({
    "sidechainId": proposal["sidechain_id"],
    "declaration": proposal["declaration"],
}, separators=(",", ":")))
PY
)

# The pinned source interface exposes proposal creation on WalletService.
# Create is a server stream; DeadlineExceeded after persistence is expected.
create_error=$(
  grpcurl -max-time 3 -plaintext \
    -d "$request" \
    "${EVMD_ENFORCER_GRPC_ADDR:-127.0.0.1:51051}" \
    cusf.mainchain.v1.WalletService/CreateSidechainProposal 2>&1 || true
)
case "$create_error" in
  *DeadlineExceeded*|*AlreadyExists*|"") ;;
  *)
    submit_error=$(
      grpcurl -max-time 5 -plaintext \
        -d "$request" \
        "${EVMD_ENFORCER_GRPC_ADDR:-127.0.0.1:51051}" \
        cusf.mainchain.v1.WalletService/SubmitSidechainProposal 2>&1 || true
    )
    case "$submit_error" in
      *AlreadyExists*|"") ;;
      *) printf '%s\n' "$create_error" >&2; printf '%s\n' "$submit_error" >&2; exit 1 ;;
    esac
    ;;
esac
attempt=1
while [ "$attempt" -le 12 ]; do
  # The patched regtest parent enforces median-time-past. The enforcer's
  # template clock is wall-clock seconds, so consecutive blocks in the same
  # second are correctly rejected as time-too-old.
  sleep 1
  sh scripts/grpc_call.sh WalletService/GenerateBlocks \
    '{"blocks":1,"ackAllProposals":true}' >/dev/null
  sidechains=$(sh scripts/grpc_call.sh ValidatorService/GetSidechains '{}')
  if printf '%s' "$sidechains" | python3 -c '
import json, sys
value = json.load(sys.stdin)
assert any(item.get("sidechainNumber") == 6 for item in value.get("sidechains", []))
' 2>/dev/null; then
    printf 'slot 6 activated after %s generated block(s)\n' "$attempt"
    exit 0
  fi
  attempt=$((attempt + 1))
done

printf '%s\n' 'slot 6 did not activate within the bounded 12-block window' >&2
exit 1
