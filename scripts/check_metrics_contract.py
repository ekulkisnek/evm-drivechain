#!/usr/bin/env python3
"""Fail-closed static check for the assembled daemon's metrics contract."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def verify(contract_path: Path, daemon_path: Path) -> dict[str, object]:
    contract = json.loads(contract_path.read_text())
    if set(contract) != {"schema", "required", "page_when_nonzero"}:
        raise ValueError("metrics contract fields differ")
    if contract["schema"] != "evm-drivechain-metrics-v1":
        raise ValueError("metrics schema differs")
    required = contract["required"]
    paging = contract["page_when_nonzero"]
    if (
        not isinstance(required, list)
        or not required
        or any(not isinstance(name, str) or not name for name in required)
        or len(required) != len(set(required))
    ):
        raise ValueError("required metrics are malformed or duplicated")
    if not isinstance(paging, list) or len(paging) != len(set(paging)):
        raise ValueError("paging metrics are malformed or duplicated")
    if not set(paging).issubset(required):
        raise ValueError("paging metric is not required")

    daemon = daemon_path.read_text()
    missing = [name for name in required if f'"{name}"' not in daemon]
    if missing:
        raise ValueError(f"daemon does not publish required metrics: {missing}")
    required_source_markers = (
        "pub metrics: SocketAddr",
        "node.metrics.prometheus = Some(checked.config.metrics)",
        "!config.metrics.ip().is_loopback()",
        "socket_addresses_collide(config.rpc.http, config.metrics)",
        "socket_addresses_collide(config.rpc.ws, config.metrics)",
        ".bundle_evidence",
        'gauge!("drivechain_bundle_age_blocks").set(bundle_age as f64)',
    )
    absent = [marker for marker in required_source_markers if marker not in daemon]
    if absent:
        raise ValueError(f"metrics safety boundary is absent: {absent}")
    return {
        "valid": True,
        "schema": contract["schema"],
        "required_count": len(required),
        "paging_count": len(paging),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--contract", type=Path, default=Path("ops/metrics-v1.json"))
    parser.add_argument(
        "--daemon", type=Path, default=Path("crates/drivechain-reth/src/daemon.rs")
    )
    args = parser.parse_args()
    print(json.dumps(verify(args.contract, args.daemon), sort_keys=True))


if __name__ == "__main__":
    main()
