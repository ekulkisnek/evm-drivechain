#!/bin/sh
set -eu

# Resource-safe verification: no Docker, network, fuzzing, Reth build, or test corpus.
export CARGO_BUILD_JOBS=1
export PYTHONDONTWRITEBYTECODE=1
CARGO_BIN=${CARGO_BIN:-cargo}
case "$CARGO_BIN" in
  */*) PATH=${CARGO_BIN%/*}:$PATH ;;
esac
export PATH

python3 scripts/test_manifest.py
python3 scripts/test_preflight_slot6.py
python3 scripts/test_construct_blinded_m6.py
python3 scripts/test_release_gates.py
python3 scripts/test_reth_sdk_preflight.py
python3 scripts/test_metrics_contract.py
python3 scripts/check_metrics_contract.py
python3 scripts/check_manifest.py manifests/local-dev-v1.json
python3 scripts/preflight_slot6.py
python3 -m json.tool manifests/release-gates-v1.json >/dev/null
python3 -m json.tool specs/dependency-provenance-v1.json >/dev/null
python3 -m json.tool specs/reth-sdk-integration-v1.json >/dev/null
# The workspace uses path-pinned upstream Reth sources. `cargo fmt --all`
# traverses those dependency trees and incorrectly treats their release-format
# choices as project changes (and can vary with the local rustfmt version).
# Check only project-owned Rust source.
find crates -type f -name '*.rs' -print0 \
  | xargs -0 rustfmt --edition 2024 --check
nice -n 15 "$CARGO_BIN" clippy --workspace --all-features --all-targets --locked --offline -- -D warnings
nice -n 15 "$CARGO_BIN" test --workspace --all-features --locked --offline

set +e
python3 scripts/check_release_gates.py
result=$?
set -e
if [ "$result" -eq 0 ]; then
  printf '%s\n' 'production gates passed'
  exit 0
fi
if [ "$result" -ne 1 ]; then
  exit "$result"
fi
printf '%s\n' 'lightweight checks passed; production gates remain closed'
