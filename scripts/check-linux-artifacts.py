#!/usr/bin/env python3
"""Reject Linux release executables that need a loader, shared libraries or glibc."""

import argparse
from pathlib import Path
import re
import struct


MACHINES = {"x86_64": 62, "aarch64": 183}


def check_binary(path: Path, arch: str) -> None:
    data = path.read_bytes()
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError(f"{path}: expected a little-endian ELF64 executable")
    kind, machine = struct.unpack_from("<HH", data, 16)
    if kind not in (2, 3) or machine != MACHINES[arch]:
        raise ValueError(f"{path}: expected an {arch} executable, got type={kind}, machine={machine}")
    offset = struct.unpack_from("<Q", data, 32)[0]
    entry_size, count = struct.unpack_from("<HH", data, 54)
    if entry_size != 56 or not count or offset + entry_size * count > len(data):
        raise ValueError(f"{path}: invalid ELF program header table")
    for index in range(count):
        header = struct.unpack_from("<IIQQQQQQ", data, offset + index * entry_size)
        segment, _, start, _, _, size, _, _ = header
        if start + size > len(data):
            raise ValueError(f"{path}: truncated ELF segment")
        if segment == 3:  # PT_INTERP: even a musl interpreter would break standalone installs.
            raise ValueError(f"{path}: PT_INTERP requires a dynamic loader")
        if segment == 2:  # PT_DYNAMIC is valid for static PIE, but DT_NEEDED is not.
            if size % 16:
                raise ValueError(f"{path}: invalid ELF dynamic table")
            for position in range(start, start + size, 16):
                tag, _ = struct.unpack_from("<qQ", data, position)
                if tag == 0:
                    break
                if tag == 1:
                    raise ValueError(f"{path}: DT_NEEDED requires a shared library")
    if re.search(rb"GLIBC_[0-9]", data):
        raise ValueError(f"{path}: contains a GLIBC symbol version requirement")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=MACHINES, required=True)
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args()
    for binary in args.binaries:
        try:
            check_binary(binary, args.arch)
        except (OSError, ValueError, struct.error) as error:
            parser.exit(1, f"error: {error}\n")
        print(f"PASS: {binary}: {args.arch}, no interpreter, shared libraries or GLIBC versions")


if __name__ == "__main__":
    main()
