#!/usr/bin/env python3
"""Drive the shipped identity checker — must pass for frozen EVM Drivechain identity."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check_ethside_identity.py"


class CheckEthsideIdentityTests(unittest.TestCase):
    def test_shipped_identity_checker_passes_for_evm_drivechain(self) -> None:
        """Runs the real checker entrypoint; does not re-implement its rules."""
        completed = subprocess.run(
            [sys.executable, str(CHECKER)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            msg=f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
        )
        self.assertIn("EVM Drivechain identity", completed.stdout)
        self.assertIn("slot=6", completed.stdout)
        self.assertIn("chain_id=1337", completed.stdout)
        self.assertIn("production_authorized=false", completed.stdout)

    def test_operator_facing_names_are_evm_drivechain(self) -> None:
        import json

        local_dev = json.loads((ROOT / "manifests/local-dev-v1.json").read_text(encoding="utf-8"))
        wallet = json.loads((ROOT / "manifests/wallet-network-v1.json").read_text(encoding="utf-8"))
        proposal = json.loads(
            (ROOT / "manifests/sidechain-proposal-slot6-v1.json").read_text(encoding="utf-8")
        )
        self.assertEqual(local_dev["evm"]["network_name"], "EVM Drivechain")
        self.assertEqual(wallet["wallet_addEthereumChain"]["chainName"], "EVM Drivechain")
        self.assertIn(
            "EVM Drivechain",
            proposal["declaration"]["v0"]["description"],
        )


if __name__ == "__main__":
    unittest.main()
