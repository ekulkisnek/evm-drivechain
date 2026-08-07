#!/usr/bin/env python3
"""Capacity-guarded, sequential acceptance runner for PRIMARY Windows only."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


GIB = 1024**3
MIN_START = 50 * GIB
MIN_FINISH = 30 * GIB
WORST_CASE = 20 * GIB
PINS = {
    "work/upstream-reth": "88505c7fcbfdebfd3b56d88c86b62e950043c6c4",
    "work/upstream-enforcer": "233605dcc13c89be7ed21a1d032b54c5bf1a9fe1",
    "work/upstream-proto": "3ffb810365073d4ced008598398d5a00eed2f2ba",
}
COMMANDS = [
    ["python3", "scripts/check_tree_payload_ingress.py"],
    ["cargo", "fmt", "-p", "drivechain-reth", "--", "--check"],
    ["cargo", "check", "-p", "drivechain-reth", "--lib", "--locked", "--offline", "--jobs", "1"],
    ["cargo", "test", "-p", "drivechain-reth", "--test", "canonical_tree_integration", "--locked", "--offline", "--jobs", "1"],
    ["cargo", "test", "-p", "drivechain-reth", "tree_coordinator", "--locked", "--offline", "--jobs", "1"],
    ["cargo", "test", "-p", "drivechain-reth", "live_node::tests", "--locked", "--offline", "--jobs", "1"],
    ["cargo", "test", "-p", "drivechain-reth", "bmm::tests", "--locked", "--offline", "--jobs", "1"],
    ["cargo", "clippy", "-p", "drivechain-reth", "--lib", "--locked", "--offline", "--jobs", "1", "--", "-D", "warnings"],
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def windows_c_free() -> int:
    output = subprocess.check_output(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Write((Get-PSDrive -Name C).Free)",
        ],
        text=True,
    )
    return int(output.strip())


def verify_capsule(root: Path, manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text())
    capsule_root = manifest_path.parent
    for entry in manifest["files"]:
        path = capsule_root / entry["path"]
        if not path.is_file() or path.stat().st_size != entry["bytes"] or sha256(path) != entry["sha256"]:
            raise SystemExit(f"SAFE_HALT capsule identity: {entry['path']}")
    if os.environ.get("EVMD_CACHE_KEY") != manifest["dependency_cache_key"]:
        raise SystemExit("SAFE_HALT: hot dependency/target cache key is absent or differs")
    target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target"))
    if not target.is_dir():
        raise SystemExit("SAFE_HALT: matching hot target directory is absent")
    for relative, expected in PINS.items():
        repository = root / relative
        if (
            not repository.is_dir()
            or subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "--verify", expected],
                capture_output=True,
            ).returncode
            != 0
            or subprocess.check_output(
                ["git", "-C", str(repository), "rev-parse", "HEAD"], text=True
            ).strip()
            != expected
            or subprocess.check_output(
                ["git", "-C", str(repository), "status", "--porcelain"], text=True
            ).strip()
        ):
            raise SystemExit(f"SAFE_HALT pinned repository: {relative}")


def preflight(root: Path, manifest_path: Path) -> dict:
    if os.environ.get("EVMD_ACCEPTANCE_HOST") != "PRIMARY_WINDOWS":
        raise SystemExit("SAFE_HALT: capsule is authorized only on PRIMARY Windows")
    if os.environ.get("EVMD_USDD_HEAVY_SLOT") != "RELEASED":
        raise SystemExit("SAFE_HALT: USDD has not released the one-heavy-job slot")
    if subprocess.run(["pgrep", "-f", "cargo|rustc|cc1plus"], capture_output=True).returncode == 0:
        raise SystemExit("SAFE_HALT: another Cargo/native build is active")
    verify_capsule(root, manifest_path)
    free = windows_c_free()
    if free < MIN_START or free - WORST_CASE < MIN_FINISH:
        raise SystemExit(
            f"SAFE_HALT capacity: free={free}, required_start={MIN_START}, "
            f"projected={free - WORST_CASE}, required_finish={MIN_FINISH}"
        )
    return {
        "windows_c_free_bytes": free,
        "projected_post_build_free_bytes": free - WORST_CASE,
        "worst_case_incremental_bytes": WORST_CASE,
        "one_heavy_job": True,
    }


def run(root: Path, evidence: Path) -> None:
    evidence.mkdir(parents=True, exist_ok=False)
    environment = os.environ.copy()
    environment.update(
        {
            "CARGO_BUILD_JOBS": "1",
            "CARGO_NET_OFFLINE": "true",
            "RUST_TEST_THREADS": "1",
            "PRODUCTION_AUTHORIZED": "false",
        }
    )
    results = []
    for index, command in enumerate(COMMANDS, 1):
        log = evidence / f"{index:02d}.log"
        with log.open("wb") as output:
            completed = subprocess.run(
                command,
                cwd=root,
                env=environment,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        results.append(
            {
                "command": command,
                "exit_code": completed.returncode,
                "log": log.name,
                "log_sha256": sha256(log),
                "log_bytes": log.stat().st_size,
            }
        )
        if completed.returncode:
            (evidence / "results.json").write_text(
                json.dumps({"production_authorized": False, "results": results}, indent=2)
                + "\n"
            )
            raise SystemExit(completed.returncode)
    (evidence / "results.json").write_text(
        json.dumps({"production_authorized": False, "results": results}, indent=2) + "\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--capsule-manifest", type=Path, required=True)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--evidence", type=Path, default=Path("acceptance-evidence"))
    args = parser.parse_args()
    if args.preflight == args.run:
        parser.error("select exactly one of --preflight or --run")
    root = Path(__file__).resolve().parents[1]
    result = preflight(root, args.capsule_manifest.resolve())
    print(json.dumps(result, sort_keys=True))
    if args.run:
        run(root, args.evidence.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
