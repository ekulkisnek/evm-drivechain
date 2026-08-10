#!/usr/bin/env python3
"""Crash-safe, hash-chained evidence journal for the private Drivechain soak."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from datetime import datetime, timezone
from urllib.request import Request, urlopen

VERSION = 1
ZERO = "0" * 64


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def atomic_write(path: Path, data: bytes, *, create: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if create and path.exists():
        raise ValueError(f"SAFE_HALT already exists: {path}")
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if create and path.exists():
            raise ValueError(f"SAFE_HALT already exists: {path}")
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def rpc(url: str, method: str, params: list[object], auth: str | None = None) -> object:
    body = canonical({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    headers = {"content-type": "application/json"}
    if auth:
        headers["authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    with urlopen(Request(url, data=body, headers=headers), timeout=10) as response:
        result = json.load(response)
    if "error" in result or "result" not in result:
        raise ValueError(f"SAFE_HALT RPC {method}: {result.get('error', 'missing result')}")
    return result["result"]


def read_manifest(root: Path) -> dict:
    value = json.loads((root / "manifest.json").read_text())
    if value.get("version") != VERSION or value.get("manifest_sha256") != digest(
        {key: item for key, item in value.items() if key != "manifest_sha256"}
    ):
        raise ValueError("SAFE_HALT manifest identity mismatch")
    return value


def read_samples(root: Path, manifest: dict) -> list[dict]:
    path = root / "samples.ndjson"
    samples = [] if not path.exists() else [json.loads(line) for line in path.read_text().splitlines()]
    previous = ZERO
    last_time = None
    for index, sample in enumerate(samples):
        claimed = sample.get("sample_sha256")
        body = {key: value for key, value in sample.items() if key != "sample_sha256"}
        if sample.get("sequence") != index or sample.get("previous_sha256") != previous:
            raise ValueError("SAFE_HALT sample sequence/hash-chain mismatch")
        if claimed != digest(body):
            raise ValueError("SAFE_HALT sample digest mismatch")
        timestamp = datetime.fromisoformat(sample["observed_at"].replace("Z", "+00:00"))
        if last_time is not None:
            gap = (timestamp - last_time).total_seconds()
            if gap <= 0 or gap > manifest["maximum_sample_gap_seconds"]:
                raise ValueError("SAFE_HALT sample timestamp gap")
        last_time = timestamp
        previous = claimed
    return samples


def init(args: argparse.Namespace) -> None:
    root = Path(args.root).resolve()
    if root.exists():
        raise ValueError(f"SAFE_HALT soak root exists: {root}")
    root.mkdir(parents=True)
    started = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    body = {
        "version": VERSION,
        "started_at": started,
        "required_duration_seconds": args.duration,
        "maximum_sample_gap_seconds": args.max_gap,
        "network": {"chain_id": args.chain_id, "sidechain_slot": args.slot},
        "identities": json.loads(Path(args.identities).read_text()),
        "endpoints": {
            "parent_rpc": args.parent_rpc,
            "evm_rpc": args.evm_rpc,
        },
    }
    body["manifest_sha256"] = digest(body)
    atomic_write(root / "manifest.json", canonical(body) + b"\n", create=True)
    atomic_write(root / "samples.ndjson", b"", create=True)


def sample(args: argparse.Namespace) -> None:
    root = Path(args.root).resolve()
    manifest = read_manifest(root)
    samples = read_samples(root, manifest)
    endpoints = manifest["endpoints"]
    parent_auth = os.environ.get("EVMD_SOAK_PARENT_RPC_AUTH")
    if not parent_auth:
        raise ValueError("SAFE_HALT EVMD_SOAK_PARENT_RPC_AUTH is required")
    parent_info = rpc(endpoints["parent_rpc"], "getblockchaininfo", [], parent_auth)
    evm_number = rpc(endpoints["evm_rpc"], "eth_blockNumber", [])
    evm_block = rpc(endpoints["evm_rpc"], "eth_getBlockByNumber", [evm_number, False])
    supply = rpc(endpoints["evm_rpc"], "drivechain_getSupply", [])
    ctip = rpc(endpoints["evm_rpc"], "drivechain_getCtip", [])
    body = {
        "version": VERSION,
        "sequence": len(samples),
        "previous_sha256": samples[-1]["sample_sha256"] if samples else ZERO,
        "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "parent": {
            "height": parent_info["blocks"],
            "best_hash": parent_info["bestblockhash"],
            "chain": parent_info["chain"],
        },
        "evm": {"number": evm_number, "hash": evm_block["hash"]},
        "supply": supply,
        "ctip": ctip,
    }
    body["sample_sha256"] = digest(body)
    encoded = b"".join(canonical(item) + b"\n" for item in [*samples, body])
    atomic_write(root / "samples.ndjson", encoded)
    print(body["sample_sha256"])


def verify(args: argparse.Namespace) -> tuple[dict, list[dict]]:
    root = Path(args.root).resolve()
    manifest = read_manifest(root)
    samples = read_samples(root, manifest)
    if not samples:
        raise ValueError("SAFE_HALT soak has no samples")
    print(json.dumps({"valid": True, "samples": len(samples), "tip": samples[-1]["sample_sha256"]}))
    return manifest, samples


def finalize(args: argparse.Namespace) -> None:
    root = Path(args.root).resolve()
    manifest, samples = verify(args)
    start = datetime.fromisoformat(manifest["started_at"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(samples[-1]["observed_at"].replace("Z", "+00:00"))
    elapsed = (end - start).total_seconds()
    if elapsed < manifest["required_duration_seconds"]:
        raise ValueError("SAFE_HALT required soak duration has not elapsed")
    result = {
        "version": VERSION,
        "manifest_sha256": manifest["manifest_sha256"],
        "sample_count": len(samples),
        "sample_tip_sha256": samples[-1]["sample_sha256"],
        "elapsed_seconds": elapsed,
        "passed": True,
    }
    result["result_sha256"] = digest(result)
    atomic_write(root / "result.json", canonical(result) + b"\n", create=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    commands = result.add_subparsers(dest="command", required=True)
    command = commands.add_parser("init")
    command.add_argument("--root", required=True)
    command.add_argument("--identities", required=True)
    command.add_argument("--parent-rpc", required=True)
    command.add_argument("--evm-rpc", required=True)
    command.add_argument("--chain-id", type=int, required=True)
    command.add_argument("--slot", type=int, required=True)
    command.add_argument("--duration", type=int, default=30 * 24 * 60 * 60)
    command.add_argument("--max-gap", type=int, default=300)
    for name in ("sample", "verify", "finalize"):
        commands.add_parser(name).add_argument("--root", required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        {"init": init, "sample": sample, "verify": verify, "finalize": finalize}[args.command](args)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
