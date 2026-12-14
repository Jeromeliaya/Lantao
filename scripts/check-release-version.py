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


def check_notes(version: str) -> None:
    tag = f"v{version}"
    path = ROOT / "docs" / "releases" / f"{tag}.md"
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path}: expected a regular release notes file")
    text = re.sub(r"<!--.*?-->", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)
    heading, _, body = text.strip().partition("\n")
    match = re.fullmatch(rf"## v(\S+) → {re.escape(tag)} 更新说明", heading)
    if not match or not SEMVER.fullmatch(match[1]) or match[1] == version:
        raise ValueError(f"{path}: expected '## v<previous> → {tag} 更新说明'")
    previous = f"v{match[1]}"
    english_heading = f"## What changed since {previous}"
    if re.findall(r"^## .*", body, re.MULTILINE) != [english_heading]:
        raise ValueError(f"{path}: expected one '{english_heading}' section")
    chinese, english = re.split(rf"^{re.escape(english_heading)}$", body, flags=re.MULTILINE)

    # Headings and changelog links alone are not release summaries.
    def prose(section: str) -> str:
        section = re.sub(r"\[[^\]]*\]\([^)]+\)", "", section)
        return "\n".join(line for line in section.splitlines() if not line.lstrip().startswith("#"))

    if not re.search(r"[\u4e00-\u9fff]", prose(chinese)) or not re.search(r"[A-Za-z]", prose(english)):
        raise ValueError(f"{path}: Chinese and English release summaries are required")
    compare = f"https://github.com/Jeromeliaya/Lantao/compare/{previous}...{tag}"
    if not re.search(rf"\[[^\]\n]+\]\({re.escape(compare)}\)", english):
        raise ValueError(f"{path}: expected comparison link to {compare}")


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
    check_notes(version)
    print(f"Release versions agree: {version}" + (f" ({tag})" if tag is not None else ""))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, KeyError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
