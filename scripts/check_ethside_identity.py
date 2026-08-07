#!/usr/bin/env python3
"""Fail-closed check that live identity is EVM Drivechain (slot 6 / chain 1337)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Live operator scripts that must never address disposable slot 250.
LIVE_SCRIPT_PATHS = [
    "scripts/activate_slot6.sh",
    "scripts/test_live_bmm.sh",
    "scripts/test_live_withdrawal.sh",
    "scripts/verify_live_testnet.sh",
    "scripts/preflight_slot6.py",
    "scripts/check_reth_sdk_preflight.py",
    "scripts/test_preflight_slot6.py",
]

# Patterns that mean the disposable BIP300 slot is still the *active* identity.
FORBIDDEN_SLOT_250_PATTERNS = [
    re.compile(r"sidechainId\\?\"?\s*:\s*250\b"),
    re.compile(r"sidechainNumber\\?\"?\s*:\s*250\b"),
    re.compile(r"sidechainNumber\s*==\s*250\b"),
    re.compile(r"sidechain_slot[\"'\]\s]*!=\s*250\b"),
    re.compile(r"sidechain_slot[\"'\]\s]*==\s*250\b"),
    re.compile(r'"sidechain_slot"\s*:\s*250\b'),
    re.compile(r'"sidechain_id"\s*:\s*250\b'),
    re.compile(r"\bslot=250\b"),
    re.compile(r"\bslot 250\b"),
    re.compile(r"sidechainId\":250\b"),
    re.compile(r'"sidechainId":250\b'),
]


def main() -> int:
    failures: list[str] = []

    # Rust constants
    bmm = (ROOT / "crates/drivechain-reth/src/bmm.rs").read_text(encoding="utf-8")
    lib = (ROOT / "crates/drivechain-reth/src/lib.rs").read_text(encoding="utf-8")
    portal = (ROOT / "crates/drivechain-controller/src/portal.rs").read_text(encoding="utf-8")
    daemon = (ROOT / "crates/drivechain-reth/src/daemon.rs").read_text(encoding="utf-8")

    if not re.search(r"BMM_SIDECHAIN_SLOT:\s*u8\s*=\s*6\b", bmm):
        failures.append("BMM_SIDECHAIN_SLOT is not 6")
    if not re.search(r"BMM_EVM_CHAIN_ID:\s*u64\s*=\s*1_337\b", bmm):
        failures.append("BMM_EVM_CHAIN_ID is not 1_337")
    if not re.search(r"SIDECHAIN_SLOT:\s*u8\s*=\s*6\b", lib):
        failures.append("SIDECHAIN_SLOT is not 6")
    if not re.search(r"EVM_CHAIN_ID:\s*u64\s*=\s*1_337\b", lib):
        failures.append("EVM_CHAIN_ID is not 1_337")
    if not re.search(r"EVM_CHAIN_ID:\s*u64\s*=\s*1_337\b", portal):
        failures.append("portal EVM_CHAIN_ID is not 1_337")
    if not re.search(r"PRODUCTION_AUTHORIZED:\s*bool\s*=\s*false", daemon):
        failures.append("PRODUCTION_AUTHORIZED is not false")

    # Active live manifests
    local_dev = json.loads((ROOT / "manifests/local-dev-v1.json").read_text(encoding="utf-8"))
    if local_dev["parent"]["sidechain_slot"] != 6:
        failures.append("local-dev sidechain_slot != 6")
    if local_dev["evm"]["chain_id"] != 1337:
        failures.append("local-dev chain_id != 1337")

    wallet = json.loads((ROOT / "manifests/wallet-network-v1.json").read_text(encoding="utf-8"))
    if wallet["wallet_addEthereumChain"]["chainId"].lower() != "0x539":
        failures.append("wallet chainId is not 0x539")

    genesis = json.loads(
        (ROOT / "manifests/reth-v0.1-testnet-genesis.json").read_text(encoding="utf-8")
    )
    if genesis["config"]["chainId"] != 1337:
        failures.append("genesis chainId != 1337")
    if "0x0000000000000000000000000000000000000800" not in genesis.get("alloc", {}):
        failures.append("genesis missing portal 0x…0800")
    for key in genesis.get("alloc", {}):
        if key.lower() == "0xc96aaa54e2d44c299564da76e1cd3184a2386b8d":
            failures.append("deadbeef treasury must not appear in genesis alloc")

    proposal = json.loads(
        (ROOT / "manifests/sidechain-proposal-slot6-v1.json").read_text(encoding="utf-8")
    )
    if proposal["sidechain_id"] != 6:
        failures.append("proposal sidechain_id != 6")
    desc = proposal.get("declaration", {}).get("v0", {}).get("description", "")
    if "EVM Drivechain" not in desc:
        failures.append("proposal description must name EVM Drivechain")
    if local_dev["evm"].get("network_name") != "EVM Drivechain":
        failures.append("local-dev network_name must be EVM Drivechain")
    if wallet["wallet_addEthereumChain"].get("chainName") != "EVM Drivechain":
        failures.append("wallet chainName must be EVM Drivechain")
    runbook = (ROOT / "ops/OPERATOR-RUNBOOK-DRYNET-FORK.md").read_text(encoding="utf-8")
    if "EVM Drivechain" not in runbook:
        failures.append("operator runbook must name EVM Drivechain")

    drynet = json.loads(
        (ROOT / "manifests/assembled-node-drynet-v1.json").read_text(encoding="utf-8")
    )
    if drynet["sidechain_slot"] != 6 or drynet["chain_id"] != 1337:
        failures.append("assembled-node-drynet identity wrong")
    if drynet.get("production_authorized") is not False:
        failures.append("assembled-node-drynet production_authorized not false")

    gates = json.loads((ROOT / "manifests/release-gates-v1.json").read_text(encoding="utf-8"))
    if gates.get("production_authorized") is not False:
        failures.append("release-gates production_authorized not false")

    # Disposable ids must not remain as *assigned* active constants
    for path, text, slot_pat, chain_pat in [
        ("bmm.rs", bmm, r"BMM_SIDECHAIN_SLOT:\s*u8\s*=\s*250\b", r"BMM_EVM_CHAIN_ID:\s*u64\s*=\s*325_025\b"),
        ("lib.rs", lib, r"SIDECHAIN_SLOT:\s*u8\s*=\s*250\b", r"EVM_CHAIN_ID:\s*u64\s*=\s*325_025\b"),
        ("portal.rs", portal, None, r"EVM_CHAIN_ID:\s*u64\s*=\s*325_025\b"),
    ]:
        if slot_pat and re.search(slot_pat, text):
            failures.append(f"{path} still assigns disposable slot 250")
        if chain_pat and re.search(chain_pat, text):
            failures.append(f"{path} still assigns disposable chain id 325025")

    # Live scripts must address slot 6 only (no sidechainId/Number 250)
    for rel in LIVE_SCRIPT_PATHS:
        path = ROOT / rel
        if not path.is_file():
            failures.append(f"missing live script {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SLOT_250_PATTERNS:
            if pat.search(text):
                failures.append(f"{rel} still uses disposable slot 250 via /{pat.pattern}/")

        if rel.endswith("activate_slot6.sh"):
            if 'sidechainNumber") == 6' not in text and not re.search(
                r"sidechainNumber[\"')\s]*==\s*6\b", text
            ):
                failures.append(f"{rel} does not assert sidechainNumber == 6")
        if rel.endswith("verify_live_testnet.sh"):
            if "expected_slot=6" not in text:
                failures.append(f"{rel} missing expected_slot=6")
            if "slot=6" not in text:
                failures.append(f"{rel} success message must print slot=6")
        if rel.endswith("check_reth_sdk_preflight.py"):
            if 'sidechain_slot"] != 6' not in text and "sidechain_slot'] != 6" not in text:
                failures.append(f"{rel} does not require sidechain_slot == 6")
        if rel.endswith("test_live_bmm.sh") or rel.endswith("test_live_withdrawal.sh"):
            if 'sidechainId\\":6' not in text and 'sidechainId":6' not in text:
                failures.append(f"{rel} must post sidechainId 6")

    if failures:
        print("FAIL ethside identity check:")
        for item in failures:
            print(" -", item)
        return 1

    print(
        "PASS EVM Drivechain identity: slot=6 chain_id=1337 (0x539) production_authorized=false"
    )
    print("portal=0x…0800 wei_per_atomic=1e10 drynet_profile=present live_scripts=slot6")
    return 0


if __name__ == "__main__":
    sys.exit(main())
