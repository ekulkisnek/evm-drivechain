#!/usr/bin/env python3
"""Read-only, fail-closed preflight for the isolated slot-6 dev runtime."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import subprocess
import sys
from pathlib import Path

from check_manifest import validate

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_SLOT = 6
EXPECTED_CHAIN_ID = 1337
EXPECTED_DATABASE_SCHEMA = 3
EXPECTED_GENESIS_BASE_FEE = 1_000_000_000
EXPECTED_PROTO_COMMIT = "3ffb810365073d4ced008598398d5a00eed2f2ba"
EXPECTED_ENFORCER_AUDIT_COMMIT = "233605dcc13c89be7ed21a1d032b54c5bf1a9fe1"
EXPECTED_ENFORCER_SUBMODULE_PROTO_COMMIT = "583965e30d1117df3e92c39fc823ea25efe69528"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256d_displayed(value: bytes) -> str:
    digest = hashlib.sha256(hashlib.sha256(value).digest()).digest()
    return digest[::-1].hex()


def canonical_hex_quantity(value: object, field: str) -> int:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(f"{field} must be a canonical hex quantity")
    digits = value[2:]
    if not digits or (len(digits) > 1 and digits.startswith("0")):
        raise ValueError(f"{field} must be a canonical hex quantity")
    try:
        decoded = int(digits, 16)
    except ValueError as error:
        raise ValueError(f"{field} must be a canonical hex quantity") from error
    if value != hex(decoded):
        raise ValueError(f"{field} must be a canonical hex quantity")
    return decoded


def proposal_description(document: dict) -> bytes:
    value = document["declaration"]["v0"]
    title = value["title"].encode("utf-8")
    description = value["description"].encode("utf-8")
    if len(title) > 255:
        raise ValueError("proposal title exceeds the v0 one-byte length")
    hash_id_1 = bytes.fromhex(value["hash_id_1"]["hex"])
    hash_id_2 = bytes.fromhex(value["hash_id_2"]["hex"])
    if len(hash_id_1) != 32 or len(hash_id_2) != 20:
        raise ValueError("proposal hash identifiers have wrong length")
    return bytes((0, len(title))) + title + description + hash_id_1 + hash_id_2


def command(*args: str, timeout: float = 10) -> str:
    result = subprocess.run(
        args,
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if result.returncode:
        raise ValueError(f"command failed: {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout.strip()


def stripped_capsule_pins() -> dict[str, str] | None:
    """Authenticate a metadata-stripped portable closure before reading pins."""
    capsule_root = ROOT.parent
    verifier = capsule_root / "verify-source-closure.py"
    manifest_path = capsule_root / "SOURCE-CLOSURE-MANIFEST.json"
    if not verifier.is_file() or not manifest_path.is_file():
        return None
    try:
        subprocess.run(
            [sys.executable, str(verifier), "--root", str(capsule_root)],
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=30,
        )
        closure = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
        return None
    if closure.get("ambiguity_count") != 0:
        return None
    pins = closure.get("aggregate_contract", {}).get("pins", {})
    return pins if isinstance(pins, dict) else None


def pinned_checkout_or_closure(path: Path, component: str) -> tuple[str, bool]:
    """Return an authenticated pin and whether mutable Git metadata was used."""
    try:
        return command("git", "-C", str(path), "rev-parse", "HEAD"), True
    except ValueError:
        pins = stripped_capsule_pins()
        if pins is None or not isinstance(pins.get(component), str):
            raise ValueError(f"missing authenticated pin for {component}")
        return pins[component], False


def compose_config(profile: str | None = None) -> dict:
    args = ["docker", "compose", "-f", "infra/compose.drivechain-testnet.yml"]
    if profile is not None:
        args.extend(["--profile", profile])
    args.extend(["config", "--format", "json"])
    return json.loads(command(*args))


def check_port(host: str, port: int, mode: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.2)
        listening = sock.connect_ex((host, port)) == 0
    if mode == "free" and listening:
        raise ValueError(f"isolated runtime port already in use: {host}:{port}")
    if mode == "running" and not listening:
        raise ValueError(f"expected runtime port is not listening: {host}:{port}")


def validate_preflight(port_mode: str = "ignore") -> dict:
    manifest = validate(ROOT / "manifests/local-dev-v1.json")
    if manifest["parent"]["sidechain_slot"] != EXPECTED_SLOT:
        raise ValueError("manifest is not slot 6")
    if manifest["evm"]["chain_id"] != EXPECTED_CHAIN_ID:
        raise ValueError("manifest is not chain ID 1337")
    if manifest["security"]["database_schema"] != EXPECTED_DATABASE_SCHEMA:
        raise ValueError("manifest does not select unified journal schema 3")

    proposal_path = ROOT / "manifests/sidechain-proposal-slot6-v1.json"
    proposal = json.loads(proposal_path.read_text(encoding="utf-8"))
    if proposal["sidechain_id"] != EXPECTED_SLOT:
        raise ValueError("proposal slot does not match manifest")
    proposal_hash = sha256d_displayed(proposal_description(proposal))
    if proposal_hash != manifest["parent"]["proposal_hash"]:
        raise ValueError("manifest proposal hash does not match declaration bytes")

    genesis = json.loads(
        (ROOT / "manifests/reth-v0.1-testnet-genesis.json").read_text(encoding="utf-8")
    )
    if genesis["config"]["chainId"] != EXPECTED_CHAIN_ID:
        raise ValueError("Reth compatibility genesis chain ID mismatch")
    if int(genesis["gasLimit"], 16) != manifest["evm"]["block_gas_limit"]:
        raise ValueError("Reth compatibility genesis gas limit mismatch")
    if (
        canonical_hex_quantity(genesis.get("baseFeePerGas"), "baseFeePerGas")
        != EXPECTED_GENESIS_BASE_FEE
    ):
        raise ValueError("Reth compatibility genesis base fee must be exactly 1 gwei")
    portal_key = f"0x{manifest['evm']['system_contract']}"
    if portal_key not in genesis["alloc"]:
        raise ValueError("reserved withdrawal portal address missing from genesis")
    portal_code_present = bool(genesis["alloc"][portal_key].get("code"))

    base = compose_config()
    with_reth = compose_config("reth-compat")
    if set(base["services"]) != {"mainchain", "enforcer"}:
        raise ValueError("base runtime must contain only parent and enforcer")
    if set(with_reth["services"]) != {"mainchain", "enforcer", "reth"}:
        raise ValueError("opt-in compatibility runtime service set changed")
    if with_reth["services"]["reth"].get("profiles") != ["reth-compat"]:
        raise ValueError("stock Reth must remain explicitly opt-in")
    if with_reth.get("volumes"):
        raise ValueError("runtime must not use Docker-internal named volumes")
    subnet = with_reth["networks"]["testnet"]["ipam"]["config"]
    if subnet != [{"subnet": "172.31.250.0/24"}]:
        raise ValueError("isolated slot-derived subnet changed")
    import os
    env_root = os.environ.get("EVMD_RUNTIME_ROOT")
    if env_root:
        runtime_root = str(Path(env_root).expanduser().resolve()) + "/"
    else:
        runtime_root = str((ROOT / "runtime/evmdc-signet").resolve()) + "/"
    allowed_prefixes = (runtime_root, str((ROOT / "runtime/evmdc-signet").resolve()) + "/")
    for name, service in with_reth["services"].items():
        data_mounts = [
            value for value in service.get("volumes", [])
            if value["target"] in {"/data", "/daemon-dir"}
        ]
        if not data_mounts or any(
            value["type"] != "bind"
            or not any(
                value["source"].startswith(prefix) or value["source"].endswith(
                    "/runtime/evmdc-signet/" + value["source"].rsplit("/", 1)[-1]
                )
                or "/runtime/evmdc-signet/" in value["source"]
                or value["source"].startswith("./runtime/evmdc-signet")
                for prefix in allowed_prefixes
            )
            for value in data_mounts
        ):
            # Accept env-expanded absolute binds under EVMD_RUNTIME_ROOT or project-relative default.
            bad = [
                value["source"]
                for value in data_mounts
                if value.get("type") == "bind"
                and not (
                    any(value["source"].startswith(p) for p in allowed_prefixes)
                    or "./runtime/evmdc-signet" in value["source"]
                    or "/runtime/evmdc-signet/" in value["source"]
                )
            ]
            if bad:
                raise ValueError(
                    f"{name} state is not isolated on the external volume: {bad}"
                )

    provenance = json.loads(
        (ROOT / "specs/dependency-provenance-v1.json").read_text(encoding="utf-8")
    )
    pinned_images = {
        entry["image"] for entry in provenance["runtime_pins"] if "image" in entry
    }
    for name, service in with_reth["services"].items():
        image = service.get("image", "")
        if "@sha256:" not in image or image not in pinned_images:
            raise ValueError(f"{name} image is not an audited digest")
    if any("latest" in service.get("image", "") for service in with_reth["services"].values()):
        raise ValueError("mutable image tag in runtime")

    published_ports = []
    for service_name, service in with_reth["services"].items():
        for value in service.get("ports", []):
            host = value.get("host_ip", "127.0.0.1")
            port = int(value["published"])
            published_ports.append((host, port))
            should_check = port_mode != "ignore" and (
                port_mode != "base-running" or service_name in base["services"]
            )
            if should_check:
                check_port(host, port, "running" if port_mode == "base-running" else port_mode)
    if len(published_ports) != len(set(published_ports)):
        raise ValueError("duplicate published runtime port")

    proto_root = ROOT / "work/upstream-proto"
    enforcer_root = ROOT / "work/upstream-enforcer"
    proto_pin_actual, proto_has_git = pinned_checkout_or_closure(proto_root, "proto")
    enforcer_pin_actual, enforcer_has_git = pinned_checkout_or_closure(enforcer_root, "enforcer")
    if proto_pin_actual != EXPECTED_PROTO_COMMIT:
        raise ValueError("pinned proto checkout moved")
    if enforcer_pin_actual != EXPECTED_ENFORCER_AUDIT_COMMIT:
        raise ValueError("pinned enforcer checkout moved")
    if proto_has_git and command("git", "-C", str(proto_root), "status", "--porcelain"):
        raise ValueError("pinned proto checkout is dirty")
    if enforcer_has_git:
        if command("git", "-C", str(enforcer_root), "status", "--porcelain"):
            raise ValueError("pinned enforcer checkout is dirty")
        submodule_status = command(
            "git", "-C", str(enforcer_root), "submodule", "status",
            "cusf_sidechain_proto",
        )
        if submodule_status.split()[0].lstrip(" -+") != EXPECTED_ENFORCER_SUBMODULE_PROTO_COMMIT:
            raise ValueError("pinned enforcer proto submodule moved")
        if submodule_status.startswith(("-", "+")):
            raise ValueError("pinned enforcer proto submodule is not initialized exactly")
    else:
        pins = stripped_capsule_pins()
        if pins is None or pins.get("enforcer_proto_submodule") != EXPECTED_ENFORCER_SUBMODULE_PROTO_COMMIT:
            raise ValueError("pinned enforcer proto submodule moved")
    if EXPECTED_PROTO_COMMIT not in manifest["interfaces"]["enforcer_api"]:
        raise ValueError("manifest does not identify the pinned proto")

    proto_pin = next(
        value for value in provenance["runtime_pins"]
        if value["name"] == "cusf_sidechain_proto"
    )
    validator_path = proto_root / "proto/cusf/mainchain/v1/validator.proto"
    wallet_path = proto_root / "proto/cusf/mainchain/v1/wallet.proto"
    if sha256(validator_path) != proto_pin["validator_proto_sha256"]:
        raise ValueError("validator proto hash mismatch")
    if sha256(wallet_path) != proto_pin["wallet_proto_sha256"]:
        raise ValueError("wallet proto hash mismatch")
    validator_source = validator_path.read_text(encoding="utf-8")
    wallet_source = wallet_path.read_text(encoding="utf-8")
    required_rpcs = {
        "GetChainInfo", "GetChainTip", "GetBlockHeaderInfo", "GetBlockInfo",
        "GetBmmHStarCommitment", "GetCtip", "GetSidechains",
        "GetTwoWayPegData", "SubscribeEvents",
    }
    required_wallet_rpcs = {
        "CreateBmmCriticalDataTransaction", "BroadcastWithdrawalBundle",
    }
    if not all(f"rpc {name}(" in validator_source for name in required_rpcs):
        raise ValueError("stock validator API is missing a required method")
    if not all(f"rpc {name}(" in wallet_source for name in required_wallet_rpcs):
        raise ValueError("stock wallet API is missing a required method")
    bundle_details_available = bool(
        re.search(r"rpc Get(?:Withdrawal)?Bundle(?:Details)?\(", validator_source)
    )

    artifact = json.loads(
        (ROOT / "specs/withdrawal-portal-artifact-v1.json").read_text(encoding="utf-8")
    )
    if artifact["reserved_address"].lower() != portal_key:
        raise ValueError("portal artifact address mismatch")
    if sha256(ROOT / artifact["source"]) != artifact["source_sha256"]:
        raise ValueError("portal source evidence mismatch")
    if sha256(ROOT / artifact["compiled_artifact"]) != artifact["compiled_artifact_sha256"]:
        raise ValueError("portal compiled artifact evidence mismatch")
    runtime = json.loads(
        (ROOT / artifact["compiled_artifact"]).read_text(encoding="utf-8")
    )
    for field in artifact["runtime_bytecode_field"].split("."):
        runtime = runtime[field]
    if not isinstance(runtime, str) or not runtime.startswith("0x"):
        raise ValueError("portal runtime bytecode has noncanonical encoding")
    try:
        runtime_bytes = bytes.fromhex(runtime[2:])
    except ValueError as error:
        raise ValueError("portal runtime bytecode has nonhex encoding") from error
    if len(runtime_bytes) != artifact["runtime_bytecode_bytes"]:
        raise ValueError("portal runtime bytecode length mismatch")
    if hashlib.sha256(runtime_bytes).hexdigest() != artifact["runtime_bytecode_sha256"]:
        raise ValueError("portal runtime bytecode hash mismatch")

    docker_daemon_available = False
    try:
        subprocess.run(
            ["docker", "info"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=True,
        )
        docker_daemon_available = True
    except (subprocess.SubprocessError, OSError):
        pass

    return {
        "schema": "evmdc-slot6-preflight-v1",
        "slot": EXPECTED_SLOT,
        "chain_id": EXPECTED_CHAIN_ID,
        "genesis_base_fee_per_gas": EXPECTED_GENESIS_BASE_FEE,
        "proposal_hash": proposal_hash,
        "database_schema": EXPECTED_DATABASE_SCHEMA,
        "base_services": sorted(base["services"]),
        "reth_profile": "reth-compat",
        "reth_started": False,
        "runtime_root": runtime_root.rstrip("/"),
        "runtime_subnet": "172.31.250.0/24",
        "portal_code_present_in_compat_genesis": portal_code_present,
        "stock_bundle_details_available": bundle_details_available,
        "pinned_proto_commit": EXPECTED_PROTO_COMMIT,
        "pinned_enforcer_audit_commit": EXPECTED_ENFORCER_AUDIT_COMMIT,
        "pinned_enforcer_submodule_proto_commit": EXPECTED_ENFORCER_SUBMODULE_PROTO_COMMIT,
        "published_ports": [f"{host}:{port}" for host, port in published_ports],
        "port_check": port_mode,
        "docker_daemon_available": docker_daemon_available,
        "isolated_base_runtime_preflight": True,
        "production_capable": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check-ports",
        choices=("ignore", "free", "running", "base-running"),
        default="ignore",
        help="require all configured ports to be free, listening, or do not inspect them",
    )
    args = parser.parse_args()
    try:
        result = validate_preflight(args.check_ports)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"slot-6 preflight rejected: {error}")
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
