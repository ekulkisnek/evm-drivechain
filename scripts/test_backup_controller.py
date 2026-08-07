from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "backup_controller.py"


def run(*arguments: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(value) for value in arguments)],
        text=True,
        capture_output=True,
        check=False,
    )


class ControllerBackupTests(unittest.TestCase):
    def test_create_and_verify_are_byte_exact_and_create_new(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "controller.json"
            backup = root / "backup" / "controller.json"
            source.write_bytes(b'{"generation":7,"transitions":[]}\n')

            created = run("create", source, backup)
            self.assertEqual(0, created.returncode, created.stderr)
            self.assertEqual(source.read_bytes(), backup.read_bytes())
            record = json.loads(backup.with_suffix(".json.sha256.json").read_text())
            self.assertEqual("evmdc-backup-v1", record["schema"])
            self.assertEqual(len(source.read_bytes()), record["bytes"])

            verified = run("verify", source, backup)
            self.assertEqual(0, verified.returncode, verified.stderr)
            self.assertEqual(record["sha256"], verified.stdout.strip())

            duplicate = run("create", source, backup)
            self.assertNotEqual(0, duplicate.returncode)
            self.assertIn("destination must be new", duplicate.stderr)

    def test_backup_or_sidecar_corruption_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "controller.json"
            backup = root / "controller.backup"
            source.write_bytes(b"authenticated-controller-state")
            self.assertEqual(0, run("create", source, backup).returncode)

            backup.write_bytes(backup.read_bytes() + b"tampered")
            corrupted = run("verify", source, backup)
            self.assertNotEqual(0, corrupted.returncode)
            self.assertIn("backup verification failed", corrupted.stderr)

            backup.write_bytes(source.read_bytes())
            checksum = backup.with_suffix(".backup.sha256.json")
            record = json.loads(checksum.read_text())
            record["sha256"] = "00" * 32
            checksum.write_text(json.dumps(record))
            bad_sidecar = run("verify", source, backup)
            self.assertNotEqual(0, bad_sidecar.returncode)
            self.assertIn("backup verification failed", bad_sidecar.stderr)


if __name__ == "__main__":
    unittest.main()
