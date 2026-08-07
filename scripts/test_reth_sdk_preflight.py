#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import unittest

from check_reth_sdk_preflight import GIB, PROVENANCE_PATH, SPEC_PATH, evaluate, validate_spec


class RethSdkPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        self.provenance = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
        self.snapshot = {
            "build_volume": "${EVMD_BUILD_VOLUME:-./runtime/build}",
            "build_volume_free_bytes": 96 * GIB,
            "system_volume_free_bytes": 8 * GIB,
            "memory_free_percent": 30,
            "logical_cpus": 10,
            "load_per_logical_cpu": 0.8,
            "swap_used_fraction": 0.9,
            "reth_processes": [],
            "competing_processes": [],
            "protected_process_max_cpu_percent": 50.0,
        }

    def test_frozen_spec_and_provenance_agree(self) -> None:
        validate_spec(self.spec, self.provenance)

    def test_exact_resource_floor_is_ready(self) -> None:
        self.assertTrue(evaluate(self.spec, self.snapshot)["ready"])

    def test_reports_exact_missing_capacity(self) -> None:
        self.snapshot["build_volume_free_bytes"] = 29 * GIB
        result = evaluate(self.spec, self.snapshot)
        self.assertFalse(result["ready"])
        self.assertEqual(result["additional_build_volume_free_gib"], 67.0)

    def test_competing_proof_process_blocks_build(self) -> None:
        self.snapshot["competing_processes"] = ["remote-usdd-prover"]
        result = evaluate(self.spec, self.snapshot)
        self.assertFalse(result["ready"])
        self.assertIn("protected proof", " ".join(result["reasons"]))

    def test_reth_process_blocks_second_build(self) -> None:
        self.snapshot["reth_processes"] = ["reth node"]
        self.assertFalse(evaluate(self.spec, self.snapshot)["ready"])

    def test_moving_source_pin_is_rejected(self) -> None:
        changed = copy.deepcopy(self.spec)
        changed["source"]["commit"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "differs"):
            validate_spec(changed, self.provenance)


if __name__ == "__main__":
    unittest.main()
