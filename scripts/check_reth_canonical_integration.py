#!/usr/bin/env python3
"""Fail-closed source check for the pinned Reth canonical-tree contract."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "specs" / "reth-canonical-tree-integration-v1.json"
RETH = ROOT / "work" / "upstream-reth"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def main() -> None:
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    require(contract["version"] == 1, "unsupported canonical-tree contract")
    require(contract["production_authorized"] is False, "production gate changed")

    head = subprocess.run(
        ["git", "-C", str(RETH), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    require(head == contract["reth"]["commit"], f"Reth HEAD mismatch: {head}")
    status = subprocess.run(
        ["git", "-C", str(RETH), "status", "--porcelain=v1"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    require(status == "", "pinned Reth checkout is dirty")

    for source in contract["reth_sources"]:
        path = RETH / source["path"]
        require(path.is_file(), f"missing pinned source: {source['path']}")
        require(
            sha256(path) == source["sha256"],
            f"pinned source hash mismatch: {source['path']}",
        )

    require(
        contract["ordering"]
        == [
            "prepared",
            "executed_block_inserted",
            "forkchoice_submitted",
            "overlay_notified",
            "forkchoice_accepted",
            "database_persisted",
            "controller_and_sidecar_committed",
            "complete",
        ],
        "canonical transition order changed",
    )
    require(
        "controller or sidecar commit before exact Reth persisted-head acknowledgement"
        in contract["forbidden_routes"],
        "Reth-first ordering guard missing",
    )
    require(
        "RethCanonicalDatabase direct save_blocks/remove_block_and_execution_above in an assembled node"
        in contract["forbidden_routes"],
        "direct database mutation guard missing",
    )
    require(
        contract["required_tree_config"]
        == {
            "persistence_threshold": 0,
            "memory_block_buffer_target": 0,
            "always_process_payload_attributes_on_canonical_head": True,
            "allow_unwind_canonical_header": True,
            "reason": contract["required_tree_config"]["reason"],
        },
        "required Reth tree persistence/unwind configuration changed",
    )
    require(
        len(contract["falsifiers"]) >= 10,
        "canonical convergence falsifier set is incomplete",
    )
    print(
        "RETH_CANONICAL_INTEGRATION_OK "
        f"version={contract['version']} reth={head} "
        f"sources={len(contract['reth_sources'])} "
        f"falsifiers={len(contract['falsifiers'])} "
        "production_authorized=false"
    )


if __name__ == "__main__":
    main()
