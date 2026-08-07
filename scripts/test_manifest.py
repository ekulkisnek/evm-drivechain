#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from check_manifest import validate


ROOT = Path(__file__).resolve().parents[1]


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads((ROOT / "manifests/local-dev-v1.json").read_text())

    def write(self, value: dict) -> Path:
        handle = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        with handle:
            json.dump(value, handle)
        return Path(handle.name)

    def test_local_development_manifest_passes(self) -> None:
        validate(ROOT / "manifests/local-dev-v1.json")

    def test_unknown_field_fails(self) -> None:
        value = copy.deepcopy(self.manifest)
        value["operator_override"] = True
        with self.assertRaisesRegex(ValueError, "unknown fields"):
            validate(self.write(value))

    def test_zero_production_identity_fails(self) -> None:
        value = copy.deepcopy(self.manifest)
        value["environment"] = "production"
        value["production_authorized"] = True
        value["evm"]["genesis_hash"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "zero identity"):
            validate(self.write(value))

    def test_unauthorized_release_candidate_fails(self) -> None:
        value = copy.deepcopy(self.manifest)
        value["environment"] = "release-candidate"
        with self.assertRaisesRegex(ValueError, "not authorized"):
            validate(self.write(value))

    def test_consensus_policy_cannot_be_silently_changed(self) -> None:
        value = copy.deepcopy(self.manifest)
        value["evm"]["consensus_policy"]["blob_transactions"] = "enabled"
        with self.assertRaisesRegex(ValueError, "unsupported EVM consensus policy"):
            validate(self.write(value))


if __name__ == "__main__":
    unittest.main()
