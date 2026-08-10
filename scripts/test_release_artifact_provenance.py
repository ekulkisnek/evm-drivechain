"""Verify deterministic RC artifact provenance without authorizing production."""

import hashlib
import json
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROVENANCE = ROOT / "evidence/rc-v4-withdrawals-provenance.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReleaseArtifactProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = json.loads(PROVENANCE.read_text())

    def test_pinned_inputs_and_evidence_match(self) -> None:
        self.assertFalse(self.document["production_authorized"])
        self.assertEqual(sha256(ROOT / "Cargo.lock"), self.document["build"]["cargo_lock_sha256"])
        evidence = self.document["withdrawal_evidence"]
        self.assertEqual(sha256(ROOT / evidence["path"]), evidence["sha256"])
        execution = self.document["ethereum_execution_spec_evidence"]
        execution_path = ROOT / execution["path"]
        self.assertEqual(sha256(execution_path), execution["sha256"])
        log = execution_path.read_text()
        self.assertIn("test result: ok. 1 passed; 0 failed", log)
        self.assertNotIn("tests (0 passed, 1 failed", log)
        self.assertGreaterEqual(log.count("0 failed, 0 skipped"), 10)
        for relative, expected in self.document["required_upstream_corrections"].items():
            self.assertEqual(sha256(ROOT / relative), expected, relative)

    def test_sbom_is_byte_reproducible(self) -> None:
        generated = subprocess.check_output(["python3", str(ROOT / "scripts/generate_sbom.py")])
        sbom = self.document["sbom"]
        self.assertEqual(hashlib.sha256(generated).hexdigest(), sbom["sha256"])
        decoded = json.loads(generated)
        self.assertEqual(decoded["bomFormat"], "CycloneDX")
        self.assertEqual(decoded["specVersion"], "1.6")
        self.assertEqual(len(decoded["components"]), sbom["components"])

    def test_local_artifact_matches_when_present(self) -> None:
        artifact = self.document["artifact"]
        path = ROOT / artifact["path"]
        if not path.is_file():
            self.skipTest("local release artifact is intentionally excluded from source control")
        self.assertEqual(path.stat().st_size, artifact["bytes"])
        self.assertEqual(sha256(path), artifact["sha256"])


if __name__ == "__main__":
    unittest.main()
