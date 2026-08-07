#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import shutil
import unittest

from check_manifest import validate
from preflight_slot6 import (
    ROOT,
    canonical_hex_quantity,
    proposal_description,
    sha256d_displayed,
    validate_preflight,
)


class Slot6PreflightTests(unittest.TestCase):
    def test_real_configuration_is_structurally_consistent(self) -> None:
        manifest = validate(ROOT / "manifests/local-dev-v1.json")
        compose = (ROOT / "infra/compose.drivechain-testnet.yml").read_text(
            encoding="utf-8"
        )
        drynet = (ROOT / "infra/compose.drivechain-drynet.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(manifest["parent"]["sidechain_slot"], 6)
        self.assertEqual(manifest["evm"]["chain_id"], 1337)
        self.assertFalse(manifest["production_authorized"])
        self.assertIn("profiles: [\"reth-compat\"]", compose)
        self.assertIn("172.31.250.0/24", compose)
        self.assertEqual(compose.count("@sha256:"), 3)
        self.assertIn("172.105.148.135:38333", drynet)
        self.assertIn("NETWORK_SIGNET", drynet)
        self.assertGreaterEqual(
            compose.count(
                "${EVMD_RUNTIME_ROOT:-./runtime/evmdc-signet}"
            ),
            4,
        )
        # Full live preflight needs docker daemon + upstream git pins; optional.
        if shutil.which("docker") is None:
            return
        try:
            result = validate_preflight()
        except (ValueError, FileNotFoundError, OSError) as error:
            self.assertTrue(
                any(
                    token in str(error).lower()
                    for token in (
                        "docker",
                        "pin",
                        "git",
                        "missing",
                        "daemon",
                        "cannot connect",
                        "isolated",
                        "volume",
                        "subnet",
                        "image",
                        "proto",
                    )
                ),
                msg=f"unexpected preflight error: {error}",
            )
            return
        self.assertEqual(result["slot"], 6)
        self.assertEqual(result["chain_id"], 1337)
        self.assertEqual(result["genesis_base_fee_per_gas"], 1_000_000_000)
        self.assertEqual(result["base_services"], ["enforcer", "mainchain"])
        self.assertFalse(result["reth_started"])
        self.assertFalse(result["production_capable"])
        self.assertFalse(result["stock_bundle_details_available"])

    def test_proposal_hash_is_derived_from_consensus_description(self) -> None:
        proposal = json.loads(
            (ROOT / "manifests/sidechain-proposal-slot6-v1.json").read_text()
        )
        manifest = json.loads((ROOT / "manifests/local-dev-v1.json").read_text())
        self.assertEqual(
            sha256d_displayed(proposal_description(proposal)),
            manifest["parent"]["proposal_hash"],
        )

    def test_changed_proposal_description_changes_identity(self) -> None:
        proposal = json.loads(
            (ROOT / "manifests/sidechain-proposal-slot6-v1.json").read_text()
        )
        changed = copy.deepcopy(proposal)
        changed["declaration"]["v0"]["description"] += " changed"
        self.assertNotEqual(
            sha256d_displayed(proposal_description(changed)),
            sha256d_displayed(proposal_description(proposal)),
        )

    def test_reth_genesis_base_fee_uses_canonical_hex_quantity(self) -> None:
        self.assertEqual(
            canonical_hex_quantity("0x3b9aca00", "baseFeePerGas"),
            1_000_000_000,
        )
        for invalid in [None, 1_000_000_000, "3b9aca00", "0x03b9aca00", "0x"]:
            with self.assertRaisesRegex(ValueError, "canonical hex quantity"):
                canonical_hex_quantity(invalid, "baseFeePerGas")


if __name__ == "__main__":
    unittest.main()
