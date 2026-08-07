#!/usr/bin/env python3

import tempfile
import unittest
from pathlib import Path

from check_protoc_include import validate_protoc_include


class ProtocIncludeTest(unittest.TestCase):
    def test_missing_environment_value_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "PROTOC_INCLUDE must name"):
            validate_protoc_include(None)

    def test_missing_well_known_proto_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "wrappers.proto"):
                validate_protoc_include(directory)

    def test_valid_include_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory)
            required = include / "google/protobuf/wrappers.proto"
            required.parent.mkdir(parents=True)
            required.write_text('syntax = "proto3";\n')
            self.assertEqual(validate_protoc_include(directory), include)


if __name__ == "__main__":
    unittest.main()
