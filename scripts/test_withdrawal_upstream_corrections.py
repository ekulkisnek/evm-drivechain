"""Verify the exact upstream correction set and its private-regtest evidence."""

import hashlib
import json
import os
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENFORCER = Path(os.environ.get("EVMD_ENFORCER_SOURCE", ROOT / "work/upstream-enforcer"))
MEMPOOL = Path(os.environ.get("EVMD_MEMPOOL_SOURCE", ROOT / "work/upstream-mempool"))
EVIDENCE = ROOT / "evidence/withdrawal-live-corrected-enforcer-v1.json"
PATCHES = {
    "patches/enforcer-ctip-output-zero-v1.patch": "89903852a163fcda4bbcd6a7a6582c48859de3e51ea94f7ce5c4be6b94d2752d",
    "patches/enforcer-blinded-m6-decode-v1.patch": "368f1f627ec61c6a69e7dfa56df1f196c338e6e08a56650b8672f7697c56261d",
    "patches/cusf-enforcer-mempool-reorg-idempotency-v1.patch": "6a7dd2f82597d1ce44f90b23eebf86a21fd5c34cea96d197fd5abc261241f02a",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class WithdrawalUpstreamCorrectionTests(unittest.TestCase):
    def test_patch_set_and_evidence_are_content_addressed(self) -> None:
        evidence = json.loads(EVIDENCE.read_text())
        recorded = {item["path"]: item["sha256"] for item in evidence["required_corrections"]}
        self.assertEqual(recorded, PATCHES)
        for relative, expected in PATCHES.items():
            self.assertEqual(sha256(ROOT / relative), expected)

    def test_live_lifecycle_conserves_value_and_uses_ctip_output_zero(self) -> None:
        evidence = json.loads(EVIDENCE.read_text())
        lifecycle = evidence["lifecycle"]
        deposit = lifecycle["deposit"]["value_parent_atomic"]
        payout = lifecycle["bundle"]["payout_parent_atomic"]
        fee = lifecycle["bundle"]["fee_parent_atomic"]
        success = lifecycle["success"]
        self.assertEqual(deposit - payout - fee, success["ctip_value_parent_atomic"])
        self.assertEqual(success["ctip_vout"], 0)
        self.assertEqual(success["payout_vout"], 1)
        self.assertEqual(success["payout_value_parent_atomic"], payout)
        self.assertEqual(lifecycle["reorg"]["reverted_ctip_value_parent_atomic"], deposit)
        self.assertEqual(lifecycle["reorg"]["restored_ctip_value_parent_atomic"], success["ctip_value_parent_atomic"])
        self.assertEqual(evidence["status"], "PASS")
        self.assertFalse(evidence["production_authorized"])

    def test_complete_parent_transaction_commits_recorded_outputs(self) -> None:
        success = json.loads(EVIDENCE.read_text())["lifecycle"]["success"]
        raw = bytes.fromhex(success["transaction_hex"])
        self.assertEqual(raw[4], 1)
        cursor = 4 + 1 + 32 + 4
        script_len = raw[cursor]
        cursor += 1 + script_len + 4
        self.assertEqual(raw[cursor], 2)
        cursor += 1
        values = []
        for _ in range(2):
            values.append(int.from_bytes(raw[cursor : cursor + 8], "little"))
            cursor += 8
            script_len = raw[cursor]
            cursor += 1 + script_len
        self.assertEqual(values, [173_000, 26_000])
        self.assertEqual(cursor + 4, len(raw))

    def test_patches_apply_to_exact_authenticated_sources_when_available(self) -> None:
        if not ENFORCER.is_dir() or not MEMPOOL.is_dir():
            self.skipTest("set EVMD_ENFORCER_SOURCE and EVMD_MEMPOOL_SOURCE to exact clean pins")
        self.assertEqual(subprocess.check_output(["git", "-C", str(ENFORCER), "rev-parse", "HEAD"], text=True).strip(), "233605dcc13c89be7ed21a1d032b54c5bf1a9fe1")
        self.assertEqual(subprocess.check_output(["git", "-C", str(MEMPOOL), "rev-parse", "HEAD"], text=True).strip(), "47c4309848216bfbd15b9d0733d9cf39e8e7b9d4")
        for relative in ("patches/enforcer-ctip-output-zero-v1.patch", "patches/enforcer-blinded-m6-decode-v1.patch"):
            subprocess.run(["git", "apply", "--check", str(ROOT / relative)], cwd=ENFORCER, check=True)
        subprocess.run(["git", "apply", "--check", str(ROOT / "patches/cusf-enforcer-mempool-reorg-idempotency-v1.patch")], cwd=MEMPOOL, check=True)


if __name__ == "__main__":
    unittest.main()
