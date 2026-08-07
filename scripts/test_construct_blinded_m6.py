#!/usr/bin/env python3

import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class BlindedM6Tests(unittest.TestCase):
    def run_builder(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["python3", str(ROOT / "scripts/construct_blinded_m6.py"), *arguments],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_byte_exact_vector(self) -> None:
        result = self.run_builder("--fee-sats", "1000", "--payout-sats", "50000", "--payout-script", "51")
        self.assertEqual(result.returncode, 0)
        output = json.loads(result.stdout)
        self.assertEqual(output["raw_hex"], "02000000000200000000000000000a6a0800000000000003e850c3000000000000015100000000")
        self.assertEqual(output["m6id"], "2d0d8e2f75a5c48f387243dea0d4c24e7bb28fcd760695d4053f78a652f6b958")

    def test_zero_payout_is_rejected(self) -> None:
        self.assertNotEqual(self.run_builder("--fee-sats", "1", "--payout-sats", "0", "--payout-script", "51").returncode, 0)

    def test_invalid_script_hex_is_rejected(self) -> None:
        self.assertNotEqual(self.run_builder("--fee-sats", "1", "--payout-sats", "1", "--payout-script", "zz").returncode, 0)


if __name__ == "__main__":
    unittest.main()
