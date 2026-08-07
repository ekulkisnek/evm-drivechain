#!/usr/bin/env python3
"""Regression tests for fail-closed production release authorization."""

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check_release_gates.py"
MANIFEST = ROOT / "manifests" / "release-gates-v1.json"


class ReleaseGateTests(unittest.TestCase):
    def run_checker(self, document: dict) -> subprocess.CompletedProcess[str]:
        # Preserve the repository-relative evidence paths used by the real manifest.
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            dir=ROOT / "manifests",
            delete=False,
            encoding="utf-8",
        ) as stream:
            json.dump(document, stream)
            path = Path(stream.name)
        try:
            return subprocess.run(
                ["python3", str(CHECKER), str(path)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
        finally:
            path.unlink()

    def setUp(self) -> None:
        self.document = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_real_manifest_remains_not_ready(self) -> None:
        result = self.run_checker(self.document)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)["production_ready"])

    def test_boolean_flip_without_machine_evidence_is_rejected(self) -> None:
        altered = copy.deepcopy(self.document)
        altered["gates"]["withdrawal_end_to_end"]["passed"] = True
        result = self.run_checker(altered)
        self.assertEqual(result.returncode, 2)
        self.assertIn("lacks machine evidence", result.stderr)

    def test_wrong_evidence_digest_is_rejected(self) -> None:
        altered = copy.deepcopy(self.document)
        altered["gates"]["canonical_encodings"]["evidence"]["sha256"] = "00" * 32
        result = self.run_checker(altered)
        self.assertEqual(result.returncode, 2)
        self.assertIn("evidence mismatch", result.stderr)

    def test_non_boolean_authorization_is_rejected(self) -> None:
        altered = copy.deepcopy(self.document)
        altered["production_authorized"] = "false"
        result = self.run_checker(altered)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
