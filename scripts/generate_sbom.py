#!/usr/bin/env python3
"""Emit a small deterministic CycloneDX inventory from the pinned Cargo lock."""
import json, tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lock = tomllib.loads((root / "Cargo.lock").read_text())
components = []
for package in sorted(lock["package"], key=lambda x: (x["name"], x["version"])):
    item = {"type":"library", "name":package["name"], "version":package["version"], "bom-ref":f"pkg:cargo/{package['name']}@{package['version']}"}
    if "checksum" in package: item["hashes"] = [{"alg":"SHA-256", "content":package["checksum"]}]
    components.append(item)
print(json.dumps({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":components}, sort_keys=True, separators=(",",":")))
