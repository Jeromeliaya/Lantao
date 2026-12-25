#!/usr/bin/env python3
"""Keep the shared install-script helpers in sync.

`scripts/lib/server-common.sh` is the canonical copy of the server
deployment/management functions used by both `scripts/deploy-server.sh`
(which sources it) and `scripts/bootstrap.sh` (which embeds it so the script
stays runnable on its own via `curl ... | bash`).

Usage:
  sync-shared-scripts.py --check    Exit non-zero if the embedded block drifted
  sync-shared-scripts.py --update   Rewrite the embedded block in bootstrap.sh
"""

from __future__ import annotations

import argparse
import pathlib
import sys

BEGIN = (
    "# >>> BEGIN shared server-common (generated from scripts/lib/server-common.sh "
    "by scripts/sync-shared-scripts.py; do not edit) >>>\n"
)
END = "# <<< END shared server-common <<<\n"
SOURCE_LINE = '. "$SCRIPT_DIR/lib/server-common.sh"'


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def extract_block(text: str, path: pathlib.Path) -> tuple[int, int]:
    """Return (start, end) offsets of the generated block including markers."""
    start = text.find(BEGIN)
    if start < 0:
        raise SystemExit(f"{path}: missing shared server-common BEGIN marker")
    if text.find(BEGIN, start + 1) >= 0:
        raise SystemExit(f"{path}: duplicate shared server-common BEGIN marker")
    body_start = start + len(BEGIN)
    end_marker = text.find(END, body_start)
    if end_marker < 0:
        raise SystemExit(f"{path}: missing shared server-common END marker")
    return start, end_marker + len(END)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify the embedded block")
    mode.add_argument("--update", action="store_true", help="rewrite the embedded block")
    args = parser.parse_args()

    root = repo_root()
    lib_path = root / "scripts" / "lib" / "server-common.sh"
    bootstrap_path = root / "scripts" / "bootstrap.sh"
    deploy_path = root / "scripts" / "deploy-server.sh"

    lib = read(lib_path)
    if not lib.strip():
        print(f"{lib_path}: shared helper library is empty", file=sys.stderr)
        return 1

    deploy = read(deploy_path)
    if SOURCE_LINE not in deploy:
        print(
            f"{deploy_path}: must source the shared helper library ({SOURCE_LINE})",
            file=sys.stderr,
        )
        return 1

    bootstrap = read(bootstrap_path)
    start, end = extract_block(bootstrap, bootstrap_path)
    embedded = bootstrap[start + len(BEGIN) : end - len(END)]

    if args.update:
        if embedded == lib:
            print("shared helper block already up to date")
            return 0
        updated = bootstrap[: start + len(BEGIN)] + lib + bootstrap[end - len(END) :]
        bootstrap_path.write_text(updated, encoding="utf-8", newline="\n")
        print(f"updated {bootstrap_path} from {lib_path}")
        return 0

    if embedded != lib:
        print(
            "error: scripts/bootstrap.sh embeds a stale copy of "
            "scripts/lib/server-common.sh; run "
            "`python3 scripts/sync-shared-scripts.py --update`",
            file=sys.stderr,
        )
        return 1
    print("shared helper scripts are in sync")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
