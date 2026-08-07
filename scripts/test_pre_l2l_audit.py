#!/usr/bin/env python3
"""Drive the shipped pre_l2l_audit entrypoint (fail-closed outreach readiness)."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "scripts" / "pre_l2l_audit.py"


class PreL2LAuditTests(unittest.TestCase):
    def test_shipped_pre_l2l_audit_exits_zero(self) -> None:
        """Runs real audit script; does not re-implement its controls."""
        completed = subprocess.run(
            [sys.executable, str(AUDIT)],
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
        self.assertIn("PASS", completed.stdout)
        self.assertIn("Ready to contact L2L", completed.stdout)
        self.assertNotIn("| FAIL |", completed.stdout)


if __name__ == "__main__":
    unittest.main()
