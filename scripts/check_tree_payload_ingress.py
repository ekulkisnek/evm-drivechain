#!/usr/bin/env python3
"""Deterministic source-only checker; never invokes Cargo or opens mutable state."""

from __future__ import annotations

import json
import hashlib
import subprocess
import sys
from pathlib import Path


RETH = "88505c7fcbfdebfd3b56d88c86b62e950043c6c4"
ENFORCER = "233605dcc13c89be7ed21a1d032b54c5bf1a9fe1"
PROTO = "3ffb810365073d4ced008598398d5a00eed2f2ba"
PROVENANCE_SHA256 = "b50c061c47c663d5d36699a35e5d343a91b01725a76f56e8bc1343127f8c3253"


def source_pin(root: Path, path: Path, component: str) -> str:
    """Resolve a source pin from Git or the authenticated stripped capsule."""
    try:
        top = subprocess.check_output(
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if Path(top).resolve() != path.resolve():
            raise subprocess.CalledProcessError(1, "nested source has no independent Git identity")
        return subprocess.check_output(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        # Portable handoffs deliberately omit mutable Git metadata.  In that
        # mode, verify every supplied source byte before using the immutable
        # component-pin contract embedded with the closure.
        capsule_root = root.parent
        verifier = capsule_root / "verify-source-closure.py"
        manifest_path = capsule_root / "SOURCE-CLOSURE-MANIFEST.json"
        try:
            subprocess.run(
                [sys.executable, str(verifier), "--root", str(capsule_root)],
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
            # Normal source checkouts retain the authenticated dependency record
            # but not nested .git transport metadata. Bind that exact record by
            # digest; never accept a declaration-only or modified provenance file.
            provenance_path = root / "specs/dependency-provenance-v1.json"
            try:
                provenance_bytes = provenance_path.read_bytes()
                if hashlib.sha256(provenance_bytes).hexdigest() != PROVENANCE_SHA256:
                    return ""
                provenance = json.loads(provenance_bytes)
                names = {
                    "reth": ("reth_sdk", "commit"),
                    "enforcer": ("bip300301_enforcer", "audited_source_commit"),
                    "proto": ("cusf_sidechain_proto", "commit"),
                }
                name, field = names[component]
                entry = next(item for item in provenance["runtime_pins"] if item["name"] == name)
                return str(entry[field])
            except (OSError, KeyError, StopIteration, json.JSONDecodeError):
                return ""
        if manifest.get("ambiguity_count") != 0:
            return ""
        return str(manifest.get("aggregate_contract", {}).get("pins", {}).get(component, ""))


def run_checks(root: Path) -> list[tuple[str, bool]]:
    service = (root / "crates/drivechain-reth/src/payload_service.rs").read_text()
    coordinator = (root / "crates/drivechain-reth/src/tree_coordinator.rs").read_text()
    daemon = (root / "crates/drivechain-reth/src/daemon.rs").read_text()
    manifest = (root / "crates/drivechain-reth/Cargo.toml").read_text()
    lock = (root / "Cargo.lock").read_text()
    spec = json.loads(
        (root / "specs/tree-payload-ingress-safe-halt-v1.json").read_text()
    )
    reth_root = root / "work/upstream-reth"
    reth_launch = (reth_root / "crates/node/builder/src/launch/engine.rs").read_text()
    reth_payload = (
        reth_root / "crates/ethereum/engine-primitives/src/payload.rs"
    ).read_text()
    tree = (reth_root / "crates/engine/tree/src/tree/mod.rs").read_text()
    checks = [
        (
            "reth_pin",
            source_pin(root, reth_root, "reth") == RETH == spec["pins"]["reth"],
        ),
        (
            "enforcer_pin",
            source_pin(
                root, root / "work/upstream-enforcer", "enforcer"
            )
            == ENFORCER
            == spec["pins"]["enforcer"],
        ),
        (
            "proto_pin",
            source_pin(root, root / "work/upstream-proto", "proto")
            == PROTO
            == spec["pins"]["proto"],
        ),
        ("production_false", spec["production_authorized"] is False and "PRODUCTION_AUTHORIZED: bool = false" in daemon),
        ("custom_payload", "struct DrivechainBuiltPayload" in service),
        ("executed_present", "fn executed_block(&self)" in service and "Some(self.executed.clone())" in service),
        ("service_event", "Events::BuiltPayload(request.payload.clone())" in service),
        ("reth_subscription", ".into_built_payload_stream()" in reth_launch and "payload.executed_block()" in reth_launch),
        ("reth_insert", "EngineApiRequest::InsertExecutedBlock" in reth_launch and "EngineApiRequest::InsertExecutedBlock(block)" in tree),
        ("public_fcu", "ConsensusEngineHandle<DrivechainEngineTypes>" in service and ".fork_choice_updated(prevalidated.state, None)" in service),
        ("fcu_token", "struct PrevalidatedForkchoiceV1" in service and "ordered_ancestor(" in service),
        ("stock_limitation", "executed_block" not in reth_payload),
        ("marker_create_new", ".create_new(true)" in coordinator and "PendingMarker" in coordinator),
        ("content_addresses", all(token in coordinator for token in ["canonical_block_bytes_sha256", "persisted_candidate_sha256", "execution_witness_sha256", "sidecar_sha256", "controller_transition_sha256"])),
        ("phase_order", all(token in coordinator for token in ["ForkchoicePrevalidated", "DatabasePersisted", "ControllerAndSidecarCommitted", "Converged"])),
        ("safe_halt", "TreeRequiredActionV1::SafeHalt" in coordinator and "controller == after || sidecar == after" in coordinator),
        ("convergence_before_clear", "verify_and_record_convergence" in coordinator and "phase != TreeCrashPhaseV1::Converged" in coordinator),
        ("daemon_tree_only", "ProjectPayloadService" in daemon and "direct_database_import: false" in daemon and "run_private_verifying_daemon_v1" in daemon),
        ("manifest_closure", all(name in manifest for name in ["reth-payload-builder", "reth-payload-primitives", "reth-engine-primitives", "tokio"])),
        ("lock_closure", all(f' \"{name}\"' in lock for name in ["reth-payload-builder", "reth-payload-primitives", "reth-engine-primitives", "either"])),
        ("primary_route", spec["later_acceptance"]["destination"] == {"host": "PRIMARY Windows", "thread": "Continue EVM project"} and spec["later_acceptance"]["transfer_now"] is False),
        ("capacity_guard", spec["later_acceptance"]["launch_guard"]["minimum_fresh_primary_physical_free_bytes"] == 50 * 1024**3 and spec["later_acceptance"]["launch_guard"]["minimum_projected_post_build_physical_free_bytes"] == 30 * 1024**3),
        ("no_forbidden_runtime", all(token not in service + coordinator + daemon for token in ["save_blocks(", "remove_block_and_execution_above(", "set_canonical_head("])),
        ("notification_repair_is_scoped", service.count("notify_canon_state(") == 1 and "pinned_reth_unwind_notification_repair: true" in daemon),
    ]
    return checks


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    checks = run_checks(root)
    failed = [name for name, passed in checks if not passed]
    print(json.dumps({"passed": len(checks) - len(failed), "failed": failed}, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
