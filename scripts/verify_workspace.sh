#!/bin/sh
set -eu

python3 scripts/test_manifest.py
python3 scripts/test_construct_blinded_m6.py
python3 scripts/check_manifest.py manifests/local-dev-v1.json
python3 -m json.tool manifests/release-gates-v1.json >/dev/null
python3 -m json.tool specs/dependency-provenance-v1.json >/dev/null

docker run --rm \
  -v "$PWD:/workspace" \
  -v evmdc-cargo-target:/target \
  -w /workspace \
  -e CARGO_HOME=/workspace/work/cargo-home \
  -e CARGO_TARGET_DIR=/target \
  rust:1.93 cargo test --workspace --all-features --locked

docker run --rm \
  -v "$PWD/e2e:/app" -w /app \
  ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46 \
  'forge test' >/dev/null

if python3 scripts/check_release_gates.py; then
  printf '%s\n' 'production gates passed'
else
  printf '%s\n' 'software checks passed; production gates remain closed'
fi
