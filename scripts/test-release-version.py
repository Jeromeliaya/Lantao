#!/usr/bin/env python3
"""Exercise the release preflight offline with a disposable repository layout."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


NOTES = """## v1.0.0 → v1.0.1 更新说明

修复了连接问题。

## What changed since v1.0.0

Fixed connection setup.

[Full Changelog](https://github.com/Jeromeliaya/Lantao/compare/v1.0.0...v1.0.1)
"""


class ReleaseVersionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.script = root / "scripts/check-release-version.py"
        self.script.parent.mkdir()
        shutil.copyfile(Path(__file__).with_name(self.script.name), self.script)
        for folder, name in [(".", "lantao-proxy"), ("android/lantao-android", "lantao-android")]:
            manifest = root / folder / "Cargo.toml"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(f'[package]\nname = "{name}"\nversion = "1.0.1"\n', encoding="utf-8")
        gradle = root / "android/lib/build.gradle.kts"
        gradle.parent.mkdir()
        gradle.write_text('version = "1.0.1"\n', encoding="utf-8")
        self.notes = root / "docs/releases/v1.0.1.md"
        self.notes.parent.mkdir(parents=True)

    def check(self, tag="v1.0.1", error=None):
        result = subprocess.run(
            [sys.executable, str(self.script), "--tag", tag], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 1 if error else 0, result.stderr)
        if error:
            self.assertIn(error, result.stderr)

    def test_valid_notes_and_mismatched_tag(self):
        self.notes.write_text(NOTES, encoding="utf-8")
        self.check()
        self.check("v1.0.2", "must match package version")

    def test_prerelease_versions_and_tag(self):
        root = self.script.parent.parent
        for relative in ("Cargo.toml", "android/lantao-android/Cargo.toml", "android/lib/build.gradle.kts"):
            path = root / relative
            path.write_text(path.read_text().replace("1.0.1", "1.0.1-rc.1"))
        self.notes.with_name("v1.0.1-rc.1.md").write_text(NOTES.replace("v1.0.1", "v1.0.1-rc.1"))
        self.check("v1.0.1-rc.1")
        self.check("v1.0.1", "must match package version")

    def test_draft_does_not_replace_missing_notes(self):
        self.notes.with_suffix(".draft.md").write_text(NOTES, encoding="utf-8")
        self.check(error="regular release notes file")

    def test_empty_or_inconsistent_notes(self):
        for text in [
            "  \n",
            NOTES.replace("→ v1.0.1", "→ v1.0.2"),
            NOTES.replace("since v1.0.0", "since v0.9.0"),
            NOTES.replace("修复了连接问题。", "### 更新"),
            NOTES.replace("Fixed connection setup.", "<!-- pending -->"),
            NOTES.replace("...v1.0.1", "...v1.0.2"),
            NOTES.split("[Full Changelog]")[0],
        ]:
            with self.subTest(text=text):
                self.notes.write_text(text, encoding="utf-8")
                self.check(error=self.notes.name)


if __name__ == "__main__":
    unittest.main()
