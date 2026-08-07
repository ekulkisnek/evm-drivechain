import ipaddress
import json
import unittest
from pathlib import Path
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parents[1]


class WalletNetworkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.network = json.loads((ROOT / "manifests/wallet-network-v1.json").read_text())
        self.manifest = json.loads((ROOT / "manifests/local-dev-v1.json").read_text())

    def test_wallet_metadata_matches_frozen_consensus_identity(self) -> None:
        params = self.network["wallet_addEthereumChain"]
        self.assertEqual(int(params["chainId"], 16), self.manifest["evm"]["chain_id"])
        self.assertEqual(params["chainName"], self.manifest["evm"]["network_name"])
        self.assertEqual(params["nativeCurrency"]["symbol"], self.manifest["evm"]["symbol"])
        self.assertEqual(params["nativeCurrency"]["decimals"], 18)
        self.assertEqual(
            self.network["withdrawal_portal"].removeprefix("0x"),
            self.manifest["evm"]["system_contract"],
        )
        self.assertEqual(
            self.network["wei_per_parent_atomic_unit"],
            self.manifest["security"]["wei_per_parent_atomic_unit"],
        )
        self.assertEqual(
            self.network["parent_atomic_decimals"],
            self.manifest["parent"]["atomic_decimals"],
        )
        self.assertFalse(self.network["production_authorized"])
        self.assertFalse(self.manifest["production_authorized"])

    def test_private_candidate_metadata_exposes_only_loopback_urls(self) -> None:
        urls = [
            *self.network["wallet_addEthereumChain"]["rpcUrls"],
            *self.network["wallet_addEthereumChain"]["blockExplorerUrls"],
            self.network["websocket_rpc"],
        ]
        for value in urls:
            parsed = urlparse(value)
            self.assertIn(parsed.scheme, {"http", "ws"})
            self.assertTrue(ipaddress.ip_address(parsed.hostname).is_loopback)
            self.assertIsNotNone(parsed.port)
            self.assertIsNone(parsed.username)
            self.assertIsNone(parsed.password)

    def test_finality_metadata_cannot_claim_ethereum_pos_finality(self) -> None:
        labels = self.network["finality_labels"]
        self.assertEqual(labels["safe_parent_depth"], self.manifest["security"]["parent_safe_depth"])
        self.assertEqual(
            labels["finalized_parent_depth"],
            self.manifest["security"]["parent_finalized_depth"],
        )
        self.assertFalse(labels["finalized_is_ethereum_pos_finality"])


if __name__ == "__main__":
    unittest.main()
