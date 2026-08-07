# Release procedure

1. Verify the frozen manifest, dependency provenance, canonical vectors, Rust tests, Solidity tests, and release gates from a clean checkout.
2. Generate the CycloneDX SBOM with `scripts/generate_sbom.py`; record hashes for source, binaries, images, genesis, manifests, and SBOM.
3. Build artifacts reproducibly from the documented pins. Sign the checksum manifest with an offline release key and publish signature plus provenance.
4. Two independent operators reproduce hashes before a release candidate is announced.
5. Production remains unauthorized unless the machine-checked gates, audits, bounty, independent operators, and elapsed soak periods all pass.

Backups use `scripts/backup_controller.py create SOURCE DESTINATION` and must be checked with `verify` before relying on them. A rebuild from authenticated parent history must produce the same controller commitment and supply snapshot.

The assembled config-v3 daemon requires a distinct loopback Prometheus socket. Validate the
required names and alert contract with `python3 scripts/check_metrics_contract.py`; never expose
the metrics listener or parent/enforcer control endpoints publicly. `drivechain_bundle_age_blocks`
is deliberately `NaN` until the stock API provides authenticated bundle history.

Embedded upstream trees exclude `.git` transport metadata. Reth's own version fields therefore
fall back to defaults in capsule builds; the signed checksum/provenance record and independently
verified source-closure manifest are authoritative for the exact Reth commit. A release must not
claim that the executable self-reports that commit.

The native withdrawal-policy fuzz lane is a separate excluded workspace under `fuzz/`; it must not
rewrite the production `Cargo.lock`. Reproduce the recorded run with cargo-fuzz 0.13.2, rustc
nightly commit `6f72b5dd5f82226a2773d40efea7bab941892a73`, the checked-in `fuzz/Cargo.lock`, an external
`CARGO_TARGET_DIR`, and the authenticated `PROTOC_INCLUDE`. Run `cargo fuzz run withdrawal_policy
-- -max_total_time=120 -timeout=5 -rss_limit_mb=4096`; any crash, timeout, sanitizer finding, root
lockfile change, or missing include directory fails the qualification.
