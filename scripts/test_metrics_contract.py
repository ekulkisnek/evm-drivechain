#!/usr/bin/env python3

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from check_metrics_contract import verify


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "ops/metrics-v1.json"
DAEMON = ROOT / "crates/drivechain-reth/src/daemon.rs"


class MetricsContractTests(unittest.TestCase):
    def test_canonical_contract_passes(self) -> None:
        result = verify(CONTRACT, DAEMON)
        self.assertTrue(result["valid"])
        self.assertEqual(result["required_count"], 10)

    def test_missing_metric_and_unknown_field_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daemon = root / "daemon.rs"
            daemon.write_text(DAEMON.read_text().replace("drivechain_ctip_mismatch", "removed", 1))
            with self.assertRaisesRegex(ValueError, "does not publish"):
                verify(CONTRACT, daemon)

            contract = json.loads(CONTRACT.read_text())
            contract["unexpected"] = True
            altered = root / "metrics.json"
            altered.write_text(json.dumps(contract))
            with self.assertRaisesRegex(ValueError, "fields differ"):
                verify(altered, DAEMON)


if __name__ == "__main__":
    unittest.main()
