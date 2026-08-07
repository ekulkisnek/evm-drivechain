#!/usr/bin/env python3
"""Fail-closed validation for the explicit protoc include directory."""

from __future__ import annotations

import os
from pathlib import Path

REQUIRED_WELL_KNOWN_PROTOS = ("google/protobuf/wrappers.proto",)


def validate_protoc_include(value: str | None) -> Path:
    if not value:
        raise ValueError("PROTOC_INCLUDE must name the protoc include directory")
    include = Path(value)
    if not include.is_dir():
        raise ValueError(f"PROTOC_INCLUDE is not a directory: {include}")
    for relative in REQUIRED_WELL_KNOWN_PROTOS:
        required = include / relative
        if not required.is_file():
            raise ValueError(
                f"PROTOC_INCLUDE is missing required well-known proto: {required}"
            )
    return include


def main() -> None:
    include = validate_protoc_include(os.environ.get("PROTOC_INCLUDE"))
    print(include)


if __name__ == "__main__":
    main()
