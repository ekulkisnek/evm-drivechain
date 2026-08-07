#!/usr/bin/env python3

from __future__ import annotations

import copy
import itertools
import json
import unittest
from pathlib import Path

from withdrawal_policy import (
    PolicyError,
    allocate_bundle_fee,
    construct_blinded_m6,
    parse_destination,
    request_id,
    validate_request,
)

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "specs" / "withdrawal-policy-v1.json"
VECTORS_PATH = ROOT / "test-vectors" / "withdrawal-policy-v1.json"


class WithdrawalPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_artifact_freezes_expected_algorithm_and_is_not_production_authorized(self) -> None:
        self.assertEqual(self.policy["schema"], "evm-drivechain-withdrawal-policy-v1")
        self.assertFalse(self.policy["production_authorized"])
        self.assertEqual(
            self.policy["fee_allocation"]["algorithm"],
            "capped-equal-share-waterfill-canonical-remainder-v1",
        )
        self.assertEqual(
            {
                item["name"]: item["dust_parent_atomic"]
                for item in self.policy["destination"]["templates"]
            },
            {
                "p2pkh": 546,
                "p2sh": 540,
                "p2wpkh_v0": 294,
                "p2wsh_v0": 330,
                "p2tr_v1": 330,
            },
        )

    def test_positive_vectors_are_byte_exact(self) -> None:
        for vector in self.vectors["positive"]:
            with self.subTest(vector=vector["name"]):
                actual = construct_blinded_m6(
                    vector["requests"], vector["bundle_fee_parent_atomic"]
                )
                self.assertEqual(actual, vector["expected"])

    def test_vectors_have_canonical_fixed_width_identity_fields(self) -> None:
        for category in ("positive", "negative"):
            for vector in self.vectors[category]:
                for request in vector["requests"]:
                    with self.subTest(category=category, vector=vector["name"]):
                        self.assertEqual(len(request["evm_tx_hash"]), 64)
                        self.assertEqual(len(bytes.fromhex(request["evm_tx_hash"])), 32)
                        self.assertEqual(len(request["requester"]), 40)
                        self.assertEqual(len(bytes.fromhex(request["requester"])), 20)

    def test_negative_vectors_fail_with_exact_code(self) -> None:
        allowed_semantics = {"portal_revert", "bundle_ineligible", "invalid_candidate"}
        for vector in self.vectors["negative"]:
            with self.subTest(vector=vector["name"]):
                self.assertIn(vector["failure_semantics"], allowed_semantics)
                with self.assertRaises(PolicyError) as raised:
                    construct_blinded_m6(
                        vector["requests"], vector["bundle_fee_parent_atomic"]
                    )
                self.assertEqual(raised.exception.code, vector["expected_error"])

    def test_every_allowed_destination_has_an_exact_dust_boundary(self) -> None:
        scripts = {
            "p2pkh": "76a914" + "11" * 20 + "88ac",
            "p2sh": "a914" + "22" * 20 + "87",
            "p2wpkh_v0": "0014" + "33" * 20,
            "p2wsh_v0": "0020" + "44" * 32,
            "p2tr_v1": "5120" + "55" * 32,
        }
        for expected_name, script in scripts.items():
            _, destination = parse_destination(script)
            self.assertEqual(destination.template, expected_name)
            request = copy.deepcopy(self.vectors["positive"][0]["requests"][0])
            request["parent_destination"] = script
            request["parent_atomic_amount"] = destination.dust_parent_atomic + 1
            request["max_parent_fee"] = 1
            validate_request(request)
            request["parent_atomic_amount"] -= 1
            with self.assertRaisesRegex(PolicyError, "dust_after_maximum_fee"):
                validate_request(request)

    def test_allocation_is_conserving_capped_and_deterministic(self) -> None:
        requests = copy.deepcopy(self.vectors["positive"][2]["requests"])
        first = allocate_bundle_fee(requests, 102)
        second = allocate_bundle_fee(copy.deepcopy(requests), 102)
        self.assertEqual(first, [1, 51, 50])
        self.assertEqual(first, second)
        self.assertEqual(sum(first), 102)
        self.assertTrue(
            all(fee <= request["max_parent_fee"] for fee, request in zip(first, requests))
        )

    def test_small_cap_space_exhaustively_conserves_value(self) -> None:
        base = self.vectors["positive"][0]["requests"][0]
        for caps in itertools.product(range(4), repeat=4):
            requests = []
            for index, cap in enumerate(caps):
                request = copy.deepcopy(base)
                request["evm_block_number"] = 100
                request["transaction_index"] = index
                request["evm_tx_hash"] = f"{index + 1:064x}"
                request["requester"] = f"{index + 1:040x}"
                request["parent_atomic_amount"] = 1000
                request["max_parent_fee"] = cap
                requests.append(request)
            for total_fee in range(sum(caps) + 1):
                allocated = allocate_bundle_fee(requests, total_fee)
                self.assertEqual(sum(allocated), total_fee)
                self.assertTrue(
                    all(value <= cap for value, cap in zip(allocated, caps))
                )
                self.assertEqual(
                    allocated,
                    allocate_bundle_fee(copy.deepcopy(requests), total_fee),
                )

    def test_request_id_commits_maximum_fee_and_exact_script(self) -> None:
        request = copy.deepcopy(self.vectors["positive"][0]["requests"][0])
        original = request_id(request)
        request["max_parent_fee"] += 1
        self.assertNotEqual(request_id(request), original)
        request["max_parent_fee"] -= 1
        request["parent_destination"] = request["parent_destination"][:-2] + "23"
        self.assertNotEqual(request_id(request), original)

    def test_same_destination_is_not_aggregated(self) -> None:
        vector = self.vectors["positive"][4]
        result = construct_blinded_m6(
            vector["requests"], vector["bundle_fee_parent_atomic"]
        )
        self.assertEqual(len(result["payouts"]), 2)
        self.assertEqual(
            vector["requests"][0]["parent_destination"],
            vector["requests"][1]["parent_destination"],
        )


if __name__ == "__main__":
    unittest.main()
