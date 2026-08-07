#!/usr/bin/env python3

import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "checker", ROOT / "scripts/check_tree_payload_ingress.py"
)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class TreePayloadIngressSourceTests(unittest.TestCase):
    def test_all_frozen_source_checks_pass(self):
        checks = CHECKER.run_checks(ROOT)
        self.assertGreaterEqual(len(checks), 20)
        self.assertEqual([], [name for name, passed in checks if not passed])

    def test_capacity_route_is_primary_only(self):
        contract = __import__("json").loads(
            (ROOT / "specs/tree-payload-ingress-safe-halt-v1.json").read_text()
        )
        later = contract["later_acceptance"]
        self.assertEqual("PRIMARY Windows", later["destination"]["host"])
        self.assertFalse(later["transfer_now"])
        self.assertEqual(
            20 * 1024**3,
            later["footprint_budget"]["worst_case_incremental_build_bytes"],
        )


if __name__ == "__main__":
    unittest.main()
