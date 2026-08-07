#!/usr/bin/env python3
"""Deterministically reseal the local disjoint source closure after accepted edits."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path


TREE_DOMAIN = b"evm-drivechain/capsule-tree/v4c\0"
AGGREGATE_DOMAIN = b"evm-drivechain/capsule-aggregate/v4c\0"
CACHE_DOMAIN = b"evm-drivechain/cache-key/v1\0"
EXCLUDED_PROJECT_PREFIXES = (
    "work/",
    "evidence/local-progress/",
    "evidence/artifacts/",
    "e2e/node_modules/",
)


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entry_bytes(entry: dict[str, object]) -> bytes:
    path = str(entry["path"]).encode()
    return (
        (b"F" if entry["kind"] == "file" else b"L")
        + b"\0"
        + len(path).to_bytes(4, "big")
        + path
        + int(str(entry["mode"]), 8).to_bytes(4, "big")
        + int(entry["bytes"]).to_bytes(8, "big")
        + bytes.fromhex(str(entry["sha256"]))
    )


def tree_root(facts: dict[str, object], entries: list[dict[str, object]]) -> str:
    encoded_facts = canonical(facts)
    value = hashlib.sha256()
    value.update(TREE_DOMAIN)
    value.update(len(encoded_facts).to_bytes(8, "big"))
    value.update(encoded_facts)
    for entry in sorted(entries, key=lambda item: str(item["path"]).encode()):
        value.update(entry_bytes(entry))
    return value.hexdigest()


def project_paths(project: Path) -> list[Path]:
    result = []
    for path in project.rglob("*"):
        if not (path.is_file() or path.is_symlink()):
            continue
        relative = path.relative_to(project).as_posix()
        if (
            relative.startswith(EXCLUDED_PROJECT_PREFIXES)
            or "/__pycache__/" in f"/{relative}"
            or relative.endswith(".pyc")
        ):
            continue
        result.append(path)
    return sorted(result, key=lambda path: path.relative_to(project).as_posix().encode())


def make_entry(project: Path, path: Path) -> dict[str, object]:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        data = os.readlink(path).encode()
        kind, mode = "symlink", "120000"
    elif stat.S_ISREG(info.st_mode):
        data = path.read_bytes()
        kind = "file"
        mode = "100755" if info.st_mode & 0o111 else "100644"
    else:
        raise ValueError(f"unsupported source entry: {path}")
    return {
        "bytes": len(data),
        "kind": kind,
        "mode": mode,
        "path": path.relative_to(project).as_posix(),
        "sha256": digest(data),
    }


def reseal(root: Path) -> dict[str, object]:
    manifest_path = root / "SOURCE-CLOSURE-MANIFEST.json"
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("ambiguity_count") != 0 or manifest.get("production_authorized") is not False:
        raise ValueError("source closure is not an accepted fail-closed baseline")
    components = manifest["components"]
    project_component = next(component for component in components if component["id"] == "project")
    project = root / "project"
    old_by_path = {entry["path"]: entry for entry in project_component["entries"]}
    entries = [make_entry(project, path) for path in project_paths(project)]
    new_by_path = {entry["path"]: entry for entry in entries}
    if len(new_by_path) != len(entries):
        raise ValueError("project source paths are duplicated")

    corrections = dict(project_component["facts"].get("corrections", {}))
    for path, entry in new_by_path.items():
        old = old_by_path.get(path)
        if old is None or old.get("sha256") != entry["sha256"]:
            corrections[path] = entry["sha256"]
    missing_corrections = set(corrections) - set(new_by_path)
    unexpected_missing = sorted(
        path for path in missing_corrections if not path.startswith(EXCLUDED_PROJECT_PREFIXES)
    )
    if unexpected_missing:
        raise ValueError(f"corrected source disappeared: {unexpected_missing[0]}")
    for path in missing_corrections - set(unexpected_missing):
        del corrections[path]
    project_component["facts"]["corrections"] = dict(sorted(corrections.items()))
    project_component["entries"] = entries
    project_component["root"] = tree_root(project_component["facts"], entries)
    manifest["corrections"] = dict(sorted(corrections.items()))

    component_contract = [
        {"id": component["id"], "layout": component["layout"], "root": component["root"]}
        for component in components
    ]
    cache_contract = manifest["cache_key_contract"]
    cache_contract["components"] = component_contract
    encoded_cache = canonical(cache_contract)
    cache_key = digest(CACHE_DOMAIN + len(encoded_cache).to_bytes(8, "big") + encoded_cache)
    manifest["cache_key"] = cache_key
    manifest["aggregate_contract"]["cache_key"] = cache_key
    manifest["aggregate_contract"]["components"] = component_contract
    encoded_aggregate = canonical(manifest["aggregate_contract"])
    manifest["aggregate_root"] = digest(
        AGGREGATE_DOMAIN + len(encoded_aggregate).to_bytes(8, "big") + encoded_aggregate
    )

    data = json.dumps(manifest, indent=2, sort_keys=True).encode() + b"\n"
    temporary = manifest_path.with_suffix(".json.new")
    with temporary.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, manifest_path)
    directory = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return {
        "aggregate_root": manifest["aggregate_root"],
        "cache_key": cache_key,
        "manifest_sha256": digest(data),
        "project_paths": len(entries),
        "project_root": project_component["root"],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(reseal(args.root.resolve()), sort_keys=True))


if __name__ == "__main__":
    main()
