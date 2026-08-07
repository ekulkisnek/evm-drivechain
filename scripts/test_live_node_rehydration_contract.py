#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "specs" / "live-node-rehydration-validation-v1.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class LiveNodeRehydrationContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
        cls.bmm = (ROOT / "crates/drivechain-reth/src/bmm.rs").read_text(encoding="utf-8")
        cls.live = (ROOT / "crates/drivechain-reth/src/live_node.rs").read_text(
            encoding="utf-8"
        )
        cls.gates = json.loads(
            (ROOT / "manifests/release-gates-v1.json").read_text(encoding="utf-8")
        )

    def test_frozen_network_and_upstream_pins(self) -> None:
        self.assertEqual(
            self.contract["frozen_identity"],
            {
                "protocol_version": 1,
                "sidechain_slot": 6,
                "evm_chain_id": 1337,
                "safe_parent_depth": 6,
                "finalized_parent_depth": 100,
            },
        )
        self.assertEqual(
            self.contract["pinned_sources"]["reth"]["commit"],
            "88505c7fcbfdebfd3b56d88c86b62e950043c6c4",
        )
        self.assertEqual(
            self.contract["pinned_sources"]["stock_enforcer"]["commit"],
            "233605dcc13c89be7ed21a1d032b54c5bf1a9fe1",
        )

    def test_source_closure_is_exact(self) -> None:
        for relative, expected in self.contract["source_sha256"].items():
            self.assertEqual(sha256(ROOT / relative), expected, relative)

    def test_candidate_restart_format_contains_complete_plan_and_bytes(self) -> None:
        self.assertIn("pub const BMM_STORE_VERSION: u16 = 5;", self.bmm)
        self.assertIn('b"evmdc/bmm-store/v5\\0"', self.bmm)
        self.assertIn("pub execution_plan: ExecutionPlan", self.bmm)
        self.assertIn("pub canonical_block_bytes: Vec<u8>", self.bmm)
        self.assertRegex(self.bmm, r"self\.execution_plan\s*\.validate\(\)")
        self.assertIn("complete_settlement_execution_plan_survives_restart", self.bmm)

    def test_producer_order_and_ambiguity_guard_are_explicit(self) -> None:
        submit = self.live.index("pub async fn submit_bid")
        begin = self.live.index("bmm.begin_bid", submit)
        network = self.live.index("adapter.submit_bid", begin)
        complete = self.live.index("bmm.complete_bid", network)
        self.assertLess(begin, network)
        self.assertLess(network, complete)
        self.assertIn(
            "bid_transport_failure_is_durable_and_never_automatically_retried",
            self.live,
        )
        self.assertIn("identity.capabilities.bmm_submission", self.live)

    def test_commitment_preflight_precedes_rehydration_and_canonicalization(self) -> None:
        accept = self.live.index("pub fn accept_parent")
        preflight = self.live.index("bmm.preflight_parent", accept)
        rehydrate = self.live.index(".rehydrate_and_stage", preflight)
        canonicalize = self.live.index("bmm.accept_parent", rehydrate)
        self.assertLess(preflight, rehydrate)
        self.assertLess(rehydrate, canonicalize)

    def test_reth_stager_rechecks_all_consensus_visible_block_fields(self) -> None:
        for expression in (
            "recovered.hash().0 != candidate.block.head.hash",
            "recovered.number() != candidate.block.head.number",
            "recovered.parent_hash().0 != candidate.block.parent_hash",
            "recovered.state_root().0 != candidate.block.head.state_root",
            "recovered.receipts_root().0 != candidate.block.head.receipts_root",
        ):
            self.assertIn(expression, self.live)
        self.assertIn("LiveRethStageError::ExecutedBlockMismatch", self.live)

    def test_unfinished_production_gates_remain_closed(self) -> None:
        self.assertFalse(self.contract["production_authorized"])
        self.assertFalse(self.gates["production_authorized"])
        self.assertTrue(self.gates["gates"]["custom_reth_sdk_node"]["passed"])
        self.assertTrue(self.gates["gates"]["packaged_private_daemon"]["passed"])
        self.assertIn(
            "not_yet_implemented", self.contract["explicit_remaining_boundary"]
        )


if __name__ == "__main__":
    unittest.main()
