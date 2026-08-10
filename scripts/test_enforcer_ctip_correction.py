import json
import os
import re
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = Path(os.environ.get("EVMD_ENFORCER_SOURCE", ROOT / "work/upstream-enforcer"))
PATCH = ROOT / "patches/enforcer-ctip-output-zero-v1.patch"


class EnforcerCtipCorrectionTests(unittest.TestCase):
    def test_exact_pin_and_unapplied_patch_are_clean(self) -> None:
        if not UPSTREAM.is_dir():
            self.skipTest("set EVMD_ENFORCER_SOURCE to the authenticated pinned checkout")
        spec = json.loads((ROOT / "specs/enforcer-ctip-correction-v1.json").read_text())
        provenance = json.loads((ROOT / "specs/dependency-provenance-v1.json").read_text())
        pin = next(item for item in provenance["runtime_pins"] if item["name"] == "bip300301_enforcer")
        self.assertEqual(pin["audited_source_commit"], spec["upstream_commit"])
        self.assertEqual(
            subprocess.run(
                ["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip(),
            spec["upstream_commit"],
        )
        subprocess.run(
            ["patch", "--dry-run", "--silent", "-p1", "-i", str(PATCH)],
            cwd=UPSTREAM,
            check=True,
        )

    def test_source_proves_treasury_output_zero_and_current_wrong_index(self) -> None:
        if not UPSTREAM.is_dir():
            self.skipTest("set EVMD_ENFORCER_SOURCE to the authenticated pinned checkout")
        types_source = (UPSTREAM / "lib/types.rs").read_text()
        mine_source = (UPSTREAM / "lib/wallet/mine.rs").read_text()
        self.assertRegex(
            types_source,
            re.compile(r"let\s+first_output\s*=\s*tx\s*\.output\s*\.first_mut\(\)", re.MULTILINE),
        )
        self.assertIn("*first_output = treasury_output;", types_source)
        self.assertIn("vout: (m6.output.len() - 1) as u32", mine_source)
        self.assertNotIn("vout: 0,\n                        },\n                        value: new_value", mine_source)

    def test_patch_changes_only_the_ctip_index(self) -> None:
        lines = PATCH.read_text().splitlines()
        removed = [line for line in lines if line.startswith("-") and not line.startswith("---")]
        added = [line for line in lines if line.startswith("+") and not line.startswith("+++")]
        self.assertEqual(removed, ["-                            vout: (m6.output.len() - 1) as u32,"])
        self.assertEqual(added, ["+                            vout: 0,"])


if __name__ == "__main__":
    unittest.main()
