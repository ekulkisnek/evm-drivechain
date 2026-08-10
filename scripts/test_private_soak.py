#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("private_soak", Path(__file__).with_name("private_soak.py"))
soak = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(soak)


class PrivateSoakTests(unittest.TestCase):
    def manifest(self, root: Path, gap: int = 300):
        body = {
            "version": 1,
            "started_at": "2026-01-01T00:00:00Z",
            "required_duration_seconds": 100,
            "maximum_sample_gap_seconds": gap,
            "network": {"chain_id": 1337, "sidechain_slot": 6},
            "identities": {},
            "endpoints": {},
        }
        body["manifest_sha256"] = soak.digest(body)
        (root / "manifest.json").write_bytes(soak.canonical(body) + b"\n")
        return body

    def samples(self, root: Path, times):
        values, previous = [], soak.ZERO
        for sequence, observed_at in enumerate(times):
            body = {"version": 1, "sequence": sequence, "previous_sha256": previous, "observed_at": observed_at}
            body["sample_sha256"] = soak.digest(body)
            values.append(body)
            previous = body["sample_sha256"]
        (root / "samples.ndjson").write_bytes(b"".join(soak.canonical(v) + b"\n" for v in values))
        return values

    def test_valid_hash_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); manifest = self.manifest(root)
            self.samples(root, ["2026-01-01T00:00:01Z", "2026-01-01T00:01:01Z"])
            self.assertEqual(len(soak.read_samples(root, manifest)), 2)

    def test_corruption_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); manifest = self.manifest(root)
            self.samples(root, ["2026-01-01T00:00:01Z"])
            value = json.loads((root / "samples.ndjson").read_text()); value["sequence"] = 9
            (root / "samples.ndjson").write_text(json.dumps(value) + "\n")
            with self.assertRaisesRegex(ValueError, "SAFE_HALT"):
                soak.read_samples(root, manifest)

    def test_gap_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); manifest = self.manifest(root, gap=10)
            self.samples(root, ["2026-01-01T00:00:01Z", "2026-01-01T00:00:12Z"])
            with self.assertRaisesRegex(ValueError, "timestamp gap"):
                soak.read_samples(root, manifest)

    def test_atomic_create_rejects_existing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "value"; soak.atomic_write(path, b"a", create=True)
            with self.assertRaisesRegex(ValueError, "SAFE_HALT"):
                soak.atomic_write(path, b"b", create=True)
            self.assertEqual(path.read_bytes(), b"a")


if __name__ == "__main__":
    unittest.main()
