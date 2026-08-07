#!/usr/bin/env python3
"""Read-only resource and pin guard for the pinned Reth SDK build."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "specs/reth-sdk-integration-v1.json"
PROVENANCE_PATH = ROOT / "specs/dependency-provenance-v1.json"
GIB = 1024**3


def command(*args: str) -> str:
    result = subprocess.run(
        args,
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    if result.returncode:
        raise ValueError(f"command failed: {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def validate_spec(spec: dict, provenance: dict) -> None:
    if spec.get("schema") != "evm-drivechain-reth-sdk-integration-v1":
        raise ValueError("unsupported Reth SDK integration spec")
    if spec.get("production_authorized") is not False:
        raise ValueError("preparation spec must not authorize production")
    source = spec["source"]
    if not re.fullmatch(r"[0-9a-f]{40}", source["commit"]):
        raise ValueError("Reth source commit is not exact")
    reth_pin = next(
        (entry for entry in provenance["runtime_pins"] if entry["name"] == "reth_sdk"),
        None,
    )
    if reth_pin is None:
        raise ValueError("Reth provenance pin is missing")
    for key in ("repository", "release", "commit"):
        if reth_pin.get(key) != source[key]:
            raise ValueError(f"Reth {key} differs between provenance and integration spec")
    budget = spec["resource_budget_gib"]
    parts = (
        budget["source_and_cargo_inputs"]
        + budget["release_and_test_build_artifacts"]
        + budget["isolated_chain_state_and_logs"]
        + budget["compatibility_fixtures"]
        + budget["failure_and_rollback_headroom"]
    )
    if parts != budget["minimum_free_before_build"]:
        raise ValueError("Reth resource budget does not sum to its minimum")
    if spec["network"]["sidechain_slot"] != 6 or spec["network"]["chain_id"] != 1337:
        raise ValueError("Reth integration identity changed")
    if spec["hard_gates"]["reth_sdk_crate_compiles"]:
        raise ValueError("unverified Reth compile gate is marked passed")


def evaluate(spec: dict, snapshot: dict) -> dict:
    guard = spec["resource_guard"]
    required = spec["resource_budget_gib"]["minimum_free_before_build"] * GIB
    reasons: list[str] = []
    if snapshot["build_volume_free_bytes"] < required:
        missing = required - snapshot["build_volume_free_bytes"]
        reasons.append(f"build volume needs {missing / GIB:.1f} GiB additional free space")
    if snapshot["system_volume_free_bytes"] < guard["minimum_system_volume_free_gib"] * GIB:
        reasons.append("system volume free space is below the safety floor")
    if snapshot["memory_free_percent"] < guard["minimum_memory_free_percent"]:
        reasons.append("available memory is below the safety floor")
    if snapshot["load_per_logical_cpu"] > guard["maximum_load_per_logical_cpu"]:
        reasons.append("system load per logical CPU is too high")
    if snapshot["swap_used_fraction"] > guard["maximum_swap_used_fraction"]:
        reasons.append("swap use is above the safety ceiling")
    if snapshot["reth_processes"]:
        reasons.append("a Reth process is already running")
    if snapshot["competing_processes"]:
        reasons.append("a protected proof or migration process is active")
    if snapshot["protected_process_max_cpu_percent"] > guard[
        "maximum_protected_process_cpu_percent"
    ]:
        reasons.append("a protected runtime process is using too much CPU")
    return {
        "schema": "evm-drivechain-reth-sdk-preflight-v1",
        "ready": not reasons,
        "reasons": reasons,
        "required_build_volume_free_gib": required / GIB,
        "current_build_volume_free_gib": snapshot["build_volume_free_bytes"] / GIB,
        "additional_build_volume_free_gib": max(
            0.0, (required - snapshot["build_volume_free_bytes"]) / GIB
        ),
        "snapshot": snapshot,
        "production_authorized": False,
    }


def collect_snapshot(spec: dict) -> dict:
    guard = spec["resource_guard"]
    build_volume = Path(guard["build_volume"])
    if not build_volume.is_dir():
        raise ValueError("configured Reth build volume is unavailable")
    build_usage = shutil.disk_usage(build_volume)
    system_usage = shutil.disk_usage("/")

    logical_cpus = os.cpu_count() or 1
    load_per_cpu = os.getloadavg()[0] / logical_cpus

    memory_output = command("memory_pressure")
    match = re.search(r"System-wide memory free percentage: (\d+)%", memory_output)
    if match is None:
        raise ValueError("cannot determine current memory availability")
    memory_free = int(match.group(1))

    swap_output = command("sysctl", "-n", "vm.swapusage")
    swap_match = re.search(
        r"total = ([0-9.]+)M\s+used = ([0-9.]+)M", swap_output
    )
    if swap_match is None:
        raise ValueError("cannot determine current swap use")
    swap_total = float(swap_match.group(1))
    swap_used = float(swap_match.group(2))

    process_output = command("ps", "-axo", "pid=,%cpu=,command=")
    competing: list[str] = []
    reth_processes: list[str] = []
    protected_max_cpu = 0.0
    patterns = [re.compile(value, re.IGNORECASE) for value in guard["competing_process_patterns"]]
    for line in process_output.splitlines():
        fields = line.strip().split(maxsplit=2)
        if len(fields) != 3:
            continue
        pid, cpu_text, process = fields
        if int(pid) == os.getpid():
            continue
        if re.search(r"(^|[/ ])reth(?:[ /]|$)", process, re.IGNORECASE):
            reth_processes.append(process)
        if any(pattern.search(process) for pattern in patterns):
            competing.append(process)
        if re.search(
            r"(colima|qemu|drivechaind|bip300301-enforcer|elementsd|bitcoind)",
            process,
            re.IGNORECASE,
        ):
            protected_max_cpu = max(protected_max_cpu, float(cpu_text))

    return {
        "build_volume": str(build_volume),
        "build_volume_free_bytes": build_usage.free,
        "system_volume_free_bytes": system_usage.free,
        "memory_free_percent": memory_free,
        "logical_cpus": logical_cpus,
        "load_per_logical_cpu": round(load_per_cpu, 3),
        "swap_used_fraction": round(swap_used / swap_total if swap_total else 0.0, 3),
        "reth_processes": reth_processes,
        "competing_processes": competing,
        "protected_process_max_cpu_percent": protected_max_cpu,
    }


def main() -> int:
    try:
        spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
        provenance = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
        validate_spec(spec, provenance)
        result = evaluate(spec, collect_snapshot(spec))
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"Reth SDK preflight rejected: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
