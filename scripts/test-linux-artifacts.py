#!/usr/bin/env python3
"""Focused negative tests for the release portability gate (standard library only)."""

import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest


sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "linux_artifacts", Path(__file__).with_name("check-linux-artifacts.py")
)
CHECKS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKS)


def elf(*, machine=62, segment=1, payload=b"", kind=2):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", header, 16, kind, machine, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return bytes(header) + struct.pack("<IIQQQQQQ", segment, 5, 120, 0, 0, len(payload), len(payload), 8) + payload


class PortabilityGate(unittest.TestCase):
    def check(self, data, arch="x86_64"):
        with tempfile.TemporaryDirectory(prefix="lantao-elf-test-") as directory:
            binary = Path(directory) / "lantao-server"
            binary.write_bytes(data)
            CHECKS.check_binary(binary, arch)

    def test_static_executables_for_both_architectures(self):
        self.check(elf())
        self.check(elf(machine=183), "aarch64")

    def test_static_pie_without_shared_libraries(self):
        self.check(elf(segment=2, kind=3, payload=struct.pack("<qQ", 0, 0)))

    def test_gnu_and_musl_dynamic_loaders_are_rejected(self):
        for interpreter in (b"/lib64/ld-linux-x86-64.so.2\0", b"/lib/ld-musl-x86_64.so.1\0"):
            with self.subTest(interpreter=interpreter), self.assertRaisesRegex(ValueError, "PT_INTERP"):
                self.check(elf(segment=3, payload=interpreter))

    def test_shared_dependency_without_interpreter_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "DT_NEEDED"):
            self.check(elf(segment=2, payload=struct.pack("<qQqQ", 1, 1, 0, 0)))

    def test_glibc_version_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "GLIBC"):
            self.check(elf(payload=b"GLIBC_2.34\0"))

    def test_wrong_architecture_and_corrupt_files_are_rejected(self):
        for data in (elf(machine=183), elf(kind=1), b"not an ELF", elf()[:100]):
            with self.subTest(data=data[:20]), self.assertRaises(ValueError):
                self.check(data)


if __name__ == "__main__":
    unittest.main()
