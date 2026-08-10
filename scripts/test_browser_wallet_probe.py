"""Keep browser/hardware qualification fail-closed until real providers exist."""

import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class BrowserWalletProbeTests(unittest.TestCase):
    def test_absent_provider_and_device_do_not_authorize_compatibility(self) -> None:
        evidence = json.loads((ROOT / "evidence/browser-wallet-probe-v1.json").read_text())
        self.assertEqual(evidence["status"], "BLOCKED_NO_PROVIDER_OR_DEVICE")
        self.assertFalse(evidence["production_authorized"])
        self.assertFalse(evidence["browser"]["injected_eip1193_provider"])
        self.assertEqual(evidence["browser"]["provider_count"], 0)
        self.assertFalse(evidence["physical_hardware"]["recognized_ledger_trezor_keepkey_or_hardware_wallet"])

    def test_probe_checks_standard_injection_shapes(self) -> None:
        probe = (ROOT / "e2e/eip1193-probe.html").read_text()
        for token in ("window.ethereum", "ethereum.providers", "isMetaMask", "isCoinbaseWallet", "isBraveWallet", "provider.request"):
            self.assertIn(token, probe)


if __name__ == "__main__":
    unittest.main()
