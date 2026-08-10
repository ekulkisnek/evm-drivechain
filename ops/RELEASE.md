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
is derived from the oldest nonterminal authenticated submission cursor in the durable journal and
is zero when no submitted bundle is pending.

Embedded upstream trees exclude `.git` transport metadata. Reth's own version fields therefore
fall back to defaults in capsule builds; the signed checksum/provenance record and independently
verified source-closure manifest are authoritative for the exact Reth commit. A release must not
claim that the executable self-reports that commit.

The native withdrawal-policy fuzz lane is an explicit standalone workspace under `fuzz/`; it must
not inherit a containing workspace or rewrite the production `Cargo.lock`. Reproduce the current
recorded run with cargo-fuzz 0.13.2, rustc nightly commit
`771916f9028e7fe56d2685f2c4f698de5d7d6a45`, the checked-in `fuzz/Cargo.lock`, an external
`CARGO_TARGET_DIR`, and the authenticated `PROTOC_INCLUDE`. First replay the complete corpus with
`cargo fuzz run withdrawal_policy fuzz/corpus/withdrawal_policy -- -runs=0`, then run
`cargo fuzz run withdrawal_policy fuzz/corpus/withdrawal_policy -- -max_total_time=120
-print_final_stats=1`; any crash, timeout, sanitizer finding, root lockfile change, or missing include
directory fails the qualification. Exact results are retained in
`evidence/withdrawal-policy-fuzz-rc-v4.json`.

The production enforcer must contain reviewed equivalents of all three content-addressed patches:
`enforcer-ctip-output-zero-v1.patch`, `enforcer-blinded-m6-decode-v1.patch`, and
`cusf-enforcer-mempool-reorg-idempotency-v1.patch`. Verify their exact source pins and rerun
`scripts/test_withdrawal_upstream_corrections.py` plus the private withdrawal success/reorg lane.
The unmodified pinned enforcer is not withdrawal-production-qualified.
