#!/usr/bin/env python3
"""Read-only resource guard for the isolated parent/enforcer live runtime."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

from preflight_slot6 import ROOT, validate_preflight

GIB = 1024 ** 3
MAX_SWAP_MIB = 512
MAX_LOAD_ONE = 3.0
MIN_MEMORY_FREE_PERCENT = 35
MIN_SYSTEM_FREE_GIB = 10
MIN_EXTERNAL_FREE_GIB = 30


def output(*args: str) -> str:
    return subprocess.run(
        args,
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    ).stdout


def swap_used_mib() -> float:
    value = output("sysctl", "-n", "vm.swapusage")
    match = re.search(r"used = ([0-9.]+)M", value)
    if match is None:
        raise ValueError("cannot parse swap usage")
    return float(match.group(1))


def memory_free_percent() -> int:
    value = output("memory_pressure", "-Q")
    match = re.search(r"free percentage: ([0-9]+)%", value)
    if match is None:
        raise ValueError("cannot parse memory pressure")
    return int(match.group(1))


def process_pressure() -> tuple[list[dict], list[dict]]:
    value = output("ps", "-axo", "pid=,rss=,%cpu=,command=")
    builders = []
    large_busy = []
    for line in value.splitlines():
        fields = line.strip().split(None, 3)
        if len(fields) != 4:
            continue
        pid, rss, cpu, command = fields
        record = {
            "pid": int(pid),
            "rss_mib": round(int(rss) / 1024, 1),
            "cpu_percent": float(cpu),
            "command": command[:160],
        }
        if re.search(r"(?:^|/)(?:cargo|rustc|xcodebuild)(?: |$)|frontend_server", command):
            builders.append(record)
        if record["rss_mib"] >= 1024 and record["cpu_percent"] >= 25:
            large_busy.append(record)
    return builders, large_busy


def main() -> int:
    reasons = []
    preflight = validate_preflight("free")
    system_free = shutil.disk_usage("/").free
    external_free = shutil.disk_usage("${EVMD_BUILD_VOLUME:-./runtime/build}").free
    swap = swap_used_mib()
    free_percent = memory_free_percent()
    load_one = os.getloadavg()[0]
    builders, large_busy = process_pressure()

    if system_free < MIN_SYSTEM_FREE_GIB * GIB:
        reasons.append(f"system disk below {MIN_SYSTEM_FREE_GIB} GiB")
    if external_free < MIN_EXTERNAL_FREE_GIB * GIB:
        reasons.append(f"external disk below {MIN_EXTERNAL_FREE_GIB} GiB")
    if swap > MAX_SWAP_MIB:
        reasons.append(f"swap above {MAX_SWAP_MIB} MiB")
    if free_percent < MIN_MEMORY_FREE_PERCENT:
        reasons.append(f"free memory below {MIN_MEMORY_FREE_PERCENT}%")
    if load_one > MAX_LOAD_ONE:
        reasons.append(f"one-minute load above {MAX_LOAD_ONE}")
    if builders:
        reasons.append("unrelated compiler/build process active")
    if large_busy:
        reasons.append("process above 1 GiB RSS and 25% CPU active")

    result = {
        "schema": "evmdc-live-runtime-guard-v1",
        "ready": not reasons,
        "reasons": reasons,
        "system_free_gib": round(system_free / GIB, 1),
        "external_free_gib": round(external_free / GIB, 1),
        "swap_used_mib": swap,
        "memory_free_percent": free_percent,
        "load_one": round(load_one, 2),
        "unrelated_builders": builders,
        "large_busy_processes": large_busy,
        "runtime_preflight": preflight["isolated_base_runtime_preflight"],
        "runtime_root": preflight["runtime_root"],
        "configured_vm": {
            "profile": "evmdc",
            "cpus": 2,
            "memory_gib": 3,
            "disk_gib": 20,
            "arch": "x86_64",
            "colima_home": "./runtime/colima",
        },
    }
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
