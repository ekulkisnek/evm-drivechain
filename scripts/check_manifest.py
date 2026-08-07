#!/usr/bin/env python3
"""Fail-closed structural and production-safety checks for manifest v1."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HASH32 = re.compile(r"^[0-9a-f]{64}$")
ADDRESS20 = re.compile(r"^[0-9a-f]{40}$")
ZERO32 = "0" * 64


def reject_unknown(value: dict, allowed: set[str], where: str) -> None:
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{where}: unknown fields {sorted(unknown)}")


def require_fields(value: dict, required: set[str], where: str) -> None:
    missing = required - set(value)
    if missing:
        raise ValueError(f"{where}: missing fields {sorted(missing)}")


def validate(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be an object")
    top = {
        "schema", "environment", "production_authorized", "protocol_version",
        "parent", "evm", "interfaces", "security", "limits",
    }
    require_fields(data, top, "manifest")
    reject_unknown(data, top, "manifest")
    if data["schema"] != "evm-drivechain-manifest-v1" or data["protocol_version"] != 1:
        raise ValueError("unsupported schema or protocol version")
    if data["environment"] not in {"local-dev", "testnet", "release-candidate", "production"}:
        raise ValueError("unknown environment")
    if not isinstance(data["production_authorized"], bool):
        raise ValueError("production_authorized must be boolean")

    parent = data["parent"]
    parent_fields = {"network", "genesis_hash", "sidechain_slot", "proposal_hash", "atomic_decimals"}
    require_fields(parent, parent_fields, "parent")
    reject_unknown(parent, parent_fields, "parent")
    if not HASH32.fullmatch(parent["genesis_hash"]) or not HASH32.fullmatch(parent["proposal_hash"]):
        raise ValueError("parent hashes must be canonical lowercase hex")
    if not 0 <= parent["sidechain_slot"] <= 255:
        raise ValueError("sidechain slot out of range")
    if not 0 <= parent["atomic_decimals"] <= 18:
        raise ValueError("parent atomic decimals out of range")

    evm = data["evm"]
    evm_fields = {
        "chain_id", "network_name", "symbol", "execution_fork", "genesis_hash",
        "system_contract", "block_gas_limit", "consensus_policy",
    }
    require_fields(evm, evm_fields, "evm")
    reject_unknown(evm, evm_fields, "evm")
    if not 1 <= evm["chain_id"] <= (2**53 - 1):
        raise ValueError("chain ID out of interoperable integer range")
    if not HASH32.fullmatch(evm["genesis_hash"]) or not ADDRESS20.fullmatch(evm["system_contract"]):
        raise ValueError("EVM hash/address must be canonical lowercase hex")
    if not re.fullmatch(r"[A-Z0-9]{2,12}", evm["symbol"]):
        raise ValueError("invalid symbol")
    policy = evm["consensus_policy"]
    policy_fields = {
        "block_environment_version", "timestamp", "beneficiary", "prev_randao",
        "blob_transactions", "parent_beacon_root", "execution_requests",
        "beacon_withdrawals", "unprotected_legacy_transactions",
        "system_operation_receipts",
    }
    require_fields(policy, policy_fields, "evm.consensus_policy")
    reject_unknown(policy, policy_fields, "evm.consensus_policy")
    expected_policy = {
        "block_environment_version": 1,
        "timestamp": "max-parent-time-or-previous-plus-one",
        "beneficiary": "producer-selected-excluding-system-addresses",
        "prev_randao": "sha256-domain-parent-hash-height-be",
        "blob_transactions": "disabled-until-da-rule",
        "parent_beacon_root": "zero-no-beacon-claim",
        "execution_requests": "empty-sha256",
        "beacon_withdrawals": "empty",
        "unprotected_legacy_transactions": False,
        "system_operation_receipts": "sidecar-only",
    }
    if policy != expected_policy:
        raise ValueError("unsupported EVM consensus policy")

    interfaces = data["interfaces"]
    interface_fields = {"controller_protocol", "adapter_protocol", "enforcer_api"}
    require_fields(interfaces, interface_fields, "interfaces")
    reject_unknown(interfaces, interface_fields, "interfaces")
    if interfaces["controller_protocol"] != 1:
        raise ValueError("unsupported controller protocol")
    if interfaces["adapter_protocol"] != 1:
        raise ValueError("unsupported adapter protocol")

    security = data["security"]
    security_fields = {"parent_safe_depth", "parent_finalized_depth", "wei_per_parent_atomic_unit", "database_schema", "require_complete_bundle_details"}
    require_fields(security, security_fields, "security")
    reject_unknown(security, security_fields, "security")
    if security["parent_safe_depth"] < 1 or security["parent_finalized_depth"] < security["parent_safe_depth"]:
        raise ValueError("invalid parent confirmation depths")
    if security["wei_per_parent_atomic_unit"] != 10 ** (18 - parent["atomic_decimals"]):
        raise ValueError("parent/EVM denomination mismatch")
    if security["database_schema"] != 3:
        raise ValueError("unsupported database schema")
    if not isinstance(security["require_complete_bundle_details"], bool):
        raise ValueError("require_complete_bundle_details must be boolean")

    limits = data["limits"]
    limit_fields = {"max_parent_events_per_block", "max_sidecar_bytes", "max_withdrawal_requests_per_bundle"}
    require_fields(limits, limit_fields, "limits")
    reject_unknown(limits, limit_fields, "limits")
    if any(not isinstance(limits[key], int) or limits[key] <= 0 for key in limit_fields):
        raise ValueError("limits must be positive integers")

    production_identity = data["environment"] in {"release-candidate", "production"} or data["production_authorized"]
    if production_identity:
        if not data["production_authorized"]:
            raise ValueError("release-candidate/production manifest is not authorized")
        if ZERO32 in {parent["genesis_hash"], parent["proposal_hash"], evm["genesis_hash"]}:
            raise ValueError("zero identity forbidden outside development")
        if "placeholder" in evm["execution_fork"] or "unfrozen" in interfaces["enforcer_api"]:
            raise ValueError("unfrozen dependency forbidden outside development")
        if policy["blob_transactions"] == "disabled-until-da-rule":
            raise ValueError("blob data-availability policy unresolved outside development")
        if policy["parent_beacon_root"] == "zero-no-beacon-claim":
            raise ValueError("beacon-root policy unresolved outside development")
        if not security["require_complete_bundle_details"]:
            raise ValueError("complete bundle details required outside development")
    return data


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_manifest.py <manifest.json>", file=sys.stderr)
        return 2
    try:
        data = validate(Path(sys.argv[1]))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
        print(f"manifest rejected: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"valid": True, "environment": data["environment"], "production_authorized": data["production_authorized"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
