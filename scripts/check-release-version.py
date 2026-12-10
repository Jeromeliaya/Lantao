#!/usr/bin/env python3
"""Check the Lantao release version across Rust, Android, Gradle and tags."""

import argparse
import os
from pathlib import Path
import re
import sys

if sys.version_info < (3, 11):
    raise SystemExit("error: release version checks require Python 3.11 or newer (tomllib)")

import tomllib


ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def package_version(relative_path: str, expected_name: str) -> str:
    with (ROOT / relative_path).open("rb") as manifest:
        package = tomllib.load(manifest)["package"]
    if package.get("name") != expected_name:
        raise ValueError(f"{relative_path}: expected package {expected_name!r}")
    version = package.get("version")
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        raise ValueError(f"{relative_path}: expected an explicit semantic package version")
    return version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="Release tag to validate (defaults to the current GitHub tag)")
    args = parser.parse_args()

    versions = {
        "Cargo.toml": package_version("Cargo.toml", "lantao-proxy"),
        "android/lantao-android/Cargo.toml": package_version(
            "android/lantao-android/Cargo.toml", "lantao-android"
        ),
    }
    gradle_path = "android/lib/build.gradle.kts"
    gradle = (ROOT / gradle_path).read_text(encoding="utf-8")
    matches = re.findall(r'^version\s*=\s*[\'\"]([^\'\"]+)[\'\"]\s*(?://[^\n]*)?$', gradle, re.MULTILINE)
    if len(matches) != 1 or not SEMVER.fullmatch(matches[0]):
        raise ValueError(f"{gradle_path}: expected exactly one explicit semantic version assignment")
    versions[gradle_path] = matches[0]

    if len(set(versions.values())) != 1:
        details = ", ".join(f"{path}={version}" for path, version in versions.items())
        raise ValueError(f"release versions disagree: {details}")
    version = versions["Cargo.toml"]
    tag = args.tag
    if tag is None and os.environ.get("GITHUB_REF_TYPE") == "tag":
        tag = os.environ.get("GITHUB_REF_NAME", "")
    if tag is not None and tag != f"v{version}":
        raise ValueError(f"release tag {tag!r} must match package version v{version}")
    print(f"Release versions agree: {version}" + (f" ({tag})" if tag is not None else ""))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, KeyError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
